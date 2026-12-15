"""Isolated end-to-end regressions for native SSH AuthZEN admission.

Warpgate and the native SSH client are real processes.  The IdP is the test
suite's disposable OIDC provider and the PDP is an in-process HTTP server; no
external AuthZEN or identity service is required.
"""

import json
import select
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer
from uuid import uuid4

import pytest
import requests
from websocket import create_connection

from .api_client import admin_client, sdk
from .approval_util import wait_for_pending_approval
from .conftest import ProcessManager
from .test_http_authzen import _oidc_user
from .test_http_user_auth_oidc import _do_oidc_login, _make_sso_provider_config
from .test_ssh_proto import common_args, setup_user_and_target
from .util import alloc_port, wait_port


class _PdpState:
    def __init__(self):
        self.decision = True
        self.search_ids = []
        self.status = 200
        self.requests = []
        self.lock = threading.Lock()


@contextmanager
def _mock_pdp():
    state = _PdpState()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler API
            length = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(length))
            with state.lock:
                state.requests.append(
                    (self.path, body, self.headers.get("authorization"))
                )
                status = state.status
                decision = state.decision
                search_ids = list(state.search_ids)
            if self.path == "/access/v1/search/resource":
                response = {
                    "results": [
                        {"type": "target", "id": target_id}
                        for target_id in search_ids
                    ]
                }
            elif self.path == "/access/v1/evaluation":
                response = {"decision": decision}
            else:
                status = 404
                response = {"error": "not found"}
            encoded = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state, server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def _counting_tcp_relay(upstream_port):
    """Forward to the disposable SSH server while counting backend dials."""

    class Relay(ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    class Handler(BaseRequestHandler):
        def handle(self):
            with server.count_lock:
                server.connection_count += 1
            with socket.create_connection(("127.0.0.1", upstream_port)) as upstream:
                sockets = (self.request, upstream)
                while True:
                    readable, _, _ = select.select(sockets, [], [], 1)
                    if not readable:
                        continue
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        destination = upstream if source is self.request else self.request
                        destination.sendall(data)

    server = Relay(("127.0.0.1", 0), Handler)
    server.connection_count = 0
    server.count_lock = threading.Lock()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _authzen_env(pdp_port, *, resource_search=False):
    env = {
        "WARPGATE_SSH_AUTHZEN_ENDPOINT": (
            f"http://127.0.0.1:{pdp_port}/access/v1/evaluation"
        ),
        "WARPGATE_SSH_AUTHZEN_BEARER_TOKEN": "test-token",
        "WARPGATE_SSH_AUTHZEN_ALLOW_INSECURE_HTTP": "true",
    }
    if resource_search:
        env["WARPGATE_SSH_AUTHZEN_RESOURCE_SEARCH_ENDPOINT"] = (
            f"http://127.0.0.1:{pdp_port}/access/v1/search/resource"
        )
    return env


def _ssh(processes, wg, selector, timeout, *, password=None):
    client = processes.start_ssh_client(
        f"{selector}@localhost",
        "-p",
        str(wg.ssh_port),
        *common_args,
        "ls",
        "/bin/sh",
        password=password,
        stderr=subprocess.PIPE,
    )
    stdout, stderr = client.communicate(timeout=timeout)
    return client.returncode, stdout, stderr


def _start_password_fixture(processes, wg_c_ed25519_pubkey, env):
    wg = processes.start_wg(env=env)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
    return wg, user, target


def test_unset_configuration_preserves_native_ssh_default(
    processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout
):
    wg, user, target = _start_password_fixture(processes, wg_c_ed25519_pubkey, {})

    code, stdout, _ = _ssh(
        processes, wg, f"{user.username}:{target.name}", timeout, password="123"
    )

    assert code == 0
    assert stdout == b"/bin/sh\n"


@pytest.mark.parametrize(
    "env",
    [
        {"WARPGATE_SSH_AUTHZEN_REQUIRED": "true"},
        {"WARPGATE_SSH_AUTHZEN_REQUIRED": ""},
        {
            "WARPGATE_SSH_AUTHZEN_ENDPOINT": "",
            "WARPGATE_SSH_AUTHZEN_BEARER_TOKEN": "",
        },
    ],
    ids=["required-without-config", "empty-required", "empty-endpoint-and-token"],
)
def test_missing_or_empty_configuration_fails_closed(
    processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, env
):
    wg, user, target = _start_password_fixture(processes, wg_c_ed25519_pubkey, env)

    code, _, _ = _ssh(
        processes, wg, f"{user.username}:{target.name}", timeout, password="123"
    )

    assert code != 0


@pytest.mark.parametrize("authzen_enabled", [False, True], ids=["disabled-control", "enabled"])
def test_ticket_is_usable_only_when_authzen_is_disabled(
    processes: ProcessManager, wg_c_ed25519_pubkey: Path, timeout, authzen_enabled
):
    with _mock_pdp() as (pdp, pdp_port):
        wg, user, target = _start_password_fixture(
            processes,
            wg_c_ed25519_pubkey,
            _authzen_env(pdp_port) if authzen_enabled else {},
        )
        url = f"https://localhost:{wg.http_port}"
        with admin_client(url) as api:
            created = api.create_ticket(
                sdk.CreateTicketRequest(
                    target_name=target.name,
                    username=user.username,
                    number_of_uses=1,
                )
            )
            ticket = next(t for t in api.get_tickets() if t.id == created.ticket.id)
            assert ticket.uses_left == 1

        code, stdout, _ = _ssh(
            processes, wg, f"ticket-{created.secret}", timeout, password="unused"
        )

        assert (code != 0) is authzen_enabled
        assert stdout == (b"" if authzen_enabled else b"/bin/sh\n")
        with admin_client(url) as api:
            tickets = [t for t in api.get_tickets() if t.id == created.ticket.id]
            if authzen_enabled:
                assert tickets[0].uses_left == 1
            else:
                assert tickets[0].uses_left == 0, (
                    "the successful control must consume the ticket"
                )
        assert pdp.requests == []


def _audit_events(url):
    with admin_client(url) as api:
        events = []
        for entry in api.get_logs(sdk.GetLogsRequest(limit=500)):
            event = dict(entry.values or {})
            # The database logger extracts the tracing `session` field from
            # `values` and exposes it as the log entry's top-level session_id.
            # Put it back into the audit-event projection so callers correlate
            # against the real session instead of merely finding an event type.
            if entry.session_id is not None:
                event["session"] = entry.session_id
            events.append(event)
        return events


def _session_audit_logs(url, session_id):
    with admin_client(url) as api:
        return [
            {
                "text": entry.text,
                "values": entry.values or {},
            }
            for entry in api.get_logs(
                sdk.GetLogsRequest(session_id=session_id, limit=500)
            )
            if entry.session_id is not None
            and str(entry.session_id) == str(session_id)
        ]


def _wait_for_session_audit_events(url, session_id, expected_events, timeout=10):
    deadline = time.monotonic() + timeout
    matching_logs = []
    while time.monotonic() < deadline:
        matching_logs = _session_audit_logs(url, session_id)
        if all(
            any(
                all(
                    entry["values"].get(key) == value
                    for key, value in expected.items()
                )
                for entry in matching_logs
            )
            for expected in expected_events
        ):
            return matching_logs
        time.sleep(0.1)

    raise AssertionError(
        f"session {session_id} did not emit {expected_events!r}; "
        f"matching session logs: {matching_logs!r}"
    )


def _ssh_session_ids(url, username):
    with admin_client(url) as api:
        return {
            str(session.id)
            for session in api.get_sessions(username=username).items
            if session.protocol == "SSH"
        }


def _wait_for_new_ssh_session_id(url, username, previous_ids, timeout=10):
    deadline = time.monotonic() + timeout
    observed_ids = set()
    while time.monotonic() < deadline:
        observed_ids = _ssh_session_ids(url, username)
        new_ids = observed_ids - previous_ids
        if len(new_ids) == 1:
            return new_ids.pop()
        assert not new_ids, f"multiple new SSH sessions appeared: {new_ids!r}"
        time.sleep(0.1)

    raise AssertionError(
        f"no new SSH session appeared for {username!r}; observed {observed_ids!r}"
    )


def _assert_authzen_audit(url, *, decision=None, operational_reason=None):
    events = _audit_events(url)
    decisions = [e for e in events if e.get("_type") == "SshAuthzenDecision1"]
    failures = [
        e for e in events if e.get("_type") == "SshAuthzenOperationalFailure1"
    ]
    if decision is not None:
        assert any(e.get("decision") == decision for e in decisions)
        assert failures == []
    else:
        assert any(e.get("reason") == operational_reason for e in failures)
        assert not any(e.get("decision") == "denied" for e in decisions)


def _cookie_header(session):
    return "; ".join(f"{cookie.name}={cookie.value}" for cookie in session.cookies)


def _menu_target(api, role, backend_port, name, *, require_approval=False):
    target = api.create_target(
        sdk.TargetDataRequest(
            name=name,
            require_approval=require_approval,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetSSHOptions(
                    kind="Ssh",
                    allow_insecure_algos=False,
                    host="127.0.0.1",
                    port=backend_port,
                    username="root",
                    auth=sdk.SSHTargetAuth(
                        sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                    ),
                )
            ),
        )
    )
    api.add_target_role(target.id, role.id)
    return target


def _wait_for_menu_entry(output, target_name, timeout):
    deadline = time.monotonic() + timeout
    while target_name.encode() not in output:
        assert time.monotonic() < deadline, (
            f"untargeted SSH menu never rendered {target_name!r}: {bytes(output)!r}"
        )
        time.sleep(0.1)


@pytest.mark.parametrize(
    "authzen_mode",
    ["disabled", "enabled", "malformed"],
    ids=["disabled-control", "enabled", "malformed"],
)
def test_browser_ssh_is_refused_when_authzen_is_not_disabled(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    timeout,
    authzen_mode,
):
    """The web-SSH API must not bypass native SSH AuthZEN admission."""
    with _mock_pdp() as (pdp, pdp_port):
        env = {
            "disabled": {},
            "enabled": _authzen_env(pdp_port),
            # A partial configuration is still treated as enabled and fails closed.
            "malformed": {"WARPGATE_SSH_AUTHZEN_REQUIRED": "true"},
        }[authzen_mode]
        wg = processes.start_wg(env=env)
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        url = f"https://localhost:{wg.http_port}"

        backend_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(backend_port)
        with _counting_tcp_relay(backend_port) as backend:
            with admin_client(url) as api:
                role = api.create_role(sdk.RoleDataRequest(name=f"web-ssh-{uuid4()}"))
                user = api.create_user(
                    sdk.CreateUserRequest(username=f"web-ssh-{uuid4()}")
                )
                api.create_password_credential(
                    user.id, sdk.NewPasswordCredential(password="password")
                )
                api.add_user_role(user.id, role.id)
                target = _menu_target(
                    api, role, backend.server_address[1], f"web-ssh-{uuid4()}"
                )

            browser = requests.Session()
            browser.verify = False
            login = browser.post(
                f"{url}/@warpgate/api/auth/login",
                json={"username": user.username, "password": "password"},
            )
            assert login.status_code // 100 == 2, login.text

            response = browser.post(
                f"{url}/@warpgate/api/web-ssh/sessions",
                json={"target_id": str(target.id)},
            )

            if authzen_mode == "disabled":
                assert response.status_code == 201, response.text
                session_id = response.json()["session_id"]
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    with backend.count_lock:
                        if backend.connection_count:
                            break
                    time.sleep(0.1)
                with backend.count_lock:
                    assert backend.connection_count == 1
                deleted = browser.delete(
                    f"{url}/@warpgate/api/web-ssh/sessions/{session_id}"
                )
                assert deleted.status_code == 204, deleted.text
            else:
                assert response.status_code == 403, response.text
                with backend.count_lock:
                    assert backend.connection_count == 0

        # Browser SSH is rejected at the HTTP admission gate: it must neither
        # evaluate policy nor get far enough to connect to the target.
        with pdp.lock:
            assert pdp.requests == []


@pytest.mark.parametrize(
    ("authzen_enabled", "evaluation_decision"),
    [(False, True), (True, True), (True, False)],
    ids=["disabled-control", "enabled-allow", "enabled-deny"],
)
def test_untargeted_menu_search_and_selection_evaluation(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    timeout,
    authzen_enabled,
    evaluation_decision,
):
    """Exercise browser approval, the real SSH menu, and target admission."""
    http_port = alloc_port()
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=_oidc_user(["ops"]),
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )

    with _mock_pdp() as (pdp, pdp_port):
        wg = processes.start_wg(
            http_port=http_port,
            config_patch={"sso_providers": [provider], "external_host": "127.0.0.1"},
            env=(
                _authzen_env(pdp_port, resource_search=True)
                if authzen_enabled
                else {}
            ),
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(wg.ssh_port, for_process=wg.process)
        url = f"https://127.0.0.1:{wg.http_port}"
        browser, response = _do_oidc_login(url, oidc_port)
        assert response.status_code // 100 == 3

        backend_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(backend_port)
        with _counting_tcp_relay(backend_port) as backend:
            with admin_client(url) as api:
                user = next(u for u in api.get_users() if u.username == "authzen-user")
                role = api.create_role(sdk.RoleDataRequest(name=f"menu-{uuid4()}"))
                api.add_user_role(user.id, role.id)
                api.update_user(
                    user.id,
                    sdk.UserDataRequest(
                        username=user.username,
                        credential_policy=sdk.UserRequireCredentialsPolicy(
                            ssh=[sdk.CredentialKind.WEBUSERAPPROVAL]
                        ),
                    ),
                )
                allowed = _menu_target(
                    api, role, backend.server_address[1], f"allowed-{uuid4()}"
                )
                filtered = _menu_target(
                    api, role, backend.server_address[1], f"pdp-denied-{uuid4()}"
                )

            with pdp.lock:
                pdp.search_ids = [str(allowed.id)]
                pdp.decision = evaluation_decision

            stream = create_connection(
                url.replace("https:", "wss:")
                + "/@warpgate/api/auth/web-auth-requests/stream",
                cookie=_cookie_header(browser),
                sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
                timeout=timeout,
            )
            client = processes.start_ssh_client(
                "-tt",
                f"{user.username}@127.0.0.1",  # deliberately no named target
                "-4",
                "-p",
                str(wg.ssh_port),
                "-i",
                "/dev/null",
                "-o",
                "PreferredAuthentications=keyboard-interactive",
                stderr=subprocess.PIPE,
            )
            output = bytearray()

            def read_client():
                while chunk := client.stdout.read1(4096):
                    output.extend(chunk)

            reader = threading.Thread(target=read_client, daemon=True)
            reader.start()
            try:
                auth_request_id = stream.recv()
                state = browser.get(
                    f"{url}/@warpgate/api/auth/state/{auth_request_id}"
                )
                state.raise_for_status()
                assert state.json()["protocol"] == "SSH"
                approved = browser.post(
                    f"{url}/@warpgate/api/auth/state/{auth_request_id}/approve",
                    json={"scope": "Once"},
                )
                approved.raise_for_status()
                _wait_for_menu_entry(output, allowed.name, timeout)
                if authzen_enabled:
                    assert filtered.name.encode() not in output
                else:
                    _wait_for_menu_entry(output, filtered.name, timeout)

                client.stdin.write(b"\r")
                client.stdin.flush()
                if evaluation_decision or not authzen_enabled:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        with backend.count_lock:
                            if backend.connection_count:
                                break
                        time.sleep(0.1)
                    with backend.count_lock:
                        assert backend.connection_count == 1, (
                            "selected SSH target never connected to the backend"
                        )
                    client.stdin.write(b"echo menu-ok\nexit\n")
                client.stdin.close()
                client.wait(timeout=timeout)
                reader.join(timeout=timeout)
            finally:
                stream.close()
                if client.poll() is None:
                    client.kill()

            assert (b"menu-ok" in output) == (
                evaluation_decision or not authzen_enabled
            )
            with backend.count_lock:
                assert backend.connection_count == (
                    1 if evaluation_decision or not authzen_enabled else 0
                )

        with pdp.lock:
            requests = list(pdp.requests)
        if not authzen_enabled:
            assert requests == []
        else:
            assert [path for path, _, _ in requests] == [
                "/access/v1/search/resource",
                "/access/v1/evaluation",
            ] + (["/access/v1/evaluation"] if evaluation_decision else [])
            assert all(authorization == "Bearer test-token" for _, _, authorization in requests)
            search, *evaluations = [body for _, body, _ in requests]
            subject = {
                "type": "user",
                "id": "authzen-sub",
                "properties": {
                    "issuer": f"http://localhost:{oidc_port}",
                    "groups": ["ops"],
                },
            }
            assert search == {
                "subject": subject,
                "action": {"name": "connect"},
                "resource": {"type": "target"},
                "page": {"limit": 100},
            }
            expected_evaluation = {
                "subject": subject,
                "action": {"name": "connect"},
                "resource": {
                    "type": "target",
                    "id": str(allowed.id),
                    "properties": {"protocol": "ssh"},
                },
            }
            assert all(evaluation == expected_evaluation for evaluation in evaluations)


def test_native_menu_cannot_select_target_excluded_by_pdp_search(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    timeout,
):
    """Typing an excluded target's exact name must not bypass PDP Search."""
    http_port = alloc_port()
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=_oidc_user(["ops"]),
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )

    with _mock_pdp() as (pdp, pdp_port):
        wg = processes.start_wg(
            http_port=http_port,
            config_patch={"sso_providers": [provider], "external_host": "127.0.0.1"},
            env=_authzen_env(pdp_port, resource_search=True),
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(wg.ssh_port, for_process=wg.process)
        url = f"https://127.0.0.1:{wg.http_port}"
        browser, response = _do_oidc_login(url, oidc_port)
        assert response.status_code // 100 == 3

        backend_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(backend_port)
        with _counting_tcp_relay(backend_port) as backend:
            with admin_client(url) as api:
                user = next(u for u in api.get_users() if u.username == "authzen-user")
                role = api.create_role(sdk.RoleDataRequest(name=f"menu-search-{uuid4()}"))
                api.add_user_role(user.id, role.id)
                api.update_user(
                    user.id,
                    sdk.UserDataRequest(
                        username=user.username,
                        credential_policy=sdk.UserRequireCredentialsPolicy(
                            ssh=[sdk.CredentialKind.WEBUSERAPPROVAL]
                        ),
                    ),
                )
                allowed = _menu_target(
                    api, role, backend.server_address[1], f"search-allowed-{uuid4()}"
                )
                excluded = _menu_target(
                    api, role, backend.server_address[1], f"search-excluded-{uuid4()}"
                )

            with pdp.lock:
                pdp.search_ids = [str(allowed.id)]
                pdp.decision = True

            stream = create_connection(
                url.replace("https:", "wss:")
                + "/@warpgate/api/auth/web-auth-requests/stream",
                cookie=_cookie_header(browser),
                sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
                timeout=timeout,
            )
            client = processes.start_ssh_client(
                "-tt",
                f"{user.username}@127.0.0.1",
                "-4",
                "-p",
                str(wg.ssh_port),
                "-i",
                "/dev/null",
                "-o",
                "PreferredAuthentications=keyboard-interactive",
                stderr=subprocess.PIPE,
            )
            output = bytearray()

            def read_client():
                while chunk := client.stdout.read1(4096):
                    output.extend(chunk)

            reader = threading.Thread(target=read_client, daemon=True)
            reader.start()
            try:
                auth_request_id = stream.recv()
                approved = browser.post(
                    f"{url}/@warpgate/api/auth/state/{auth_request_id}/approve",
                    json={"scope": "Once"},
                )
                approved.raise_for_status()
                _wait_for_menu_entry(output, allowed.name, timeout)
                assert excluded.name.encode() not in output

                client.stdin.write(excluded.name.encode() + b"\r")
                client.stdin.flush()
                deadline = time.monotonic() + timeout
                while b"No targets match the current filter." not in output:
                    assert time.monotonic() < deadline, bytes(output)
                    time.sleep(0.1)
                time.sleep(0.5)

                assert client.poll() is None
                with pdp.lock:
                    assert [path for path, _, _ in pdp.requests] == [
                        "/access/v1/search/resource"
                    ]
                with backend.count_lock:
                    assert backend.connection_count == 0

            finally:
                stream.close()
                if client.poll() is None:
                    client.kill()
                client.wait(timeout=timeout)
                reader.join(timeout=timeout)

            with backend.count_lock:
                assert backend.connection_count == 0

        with pdp.lock:
            requests = list(pdp.requests)
        assert [path for path, _, _ in requests] == [
            "/access/v1/search/resource",
        ]


@pytest.mark.parametrize("revocation", ["local", "pdp"])
def test_menu_jit_rechecks_local_and_authzen_before_backend_dial(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    timeout,
    revocation,
):
    """Revocation during the JIT wait must win over the admin's approval."""
    http_port = alloc_port()
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=_oidc_user(["ops"]),
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )

    with _mock_pdp() as (pdp, pdp_port):
        wg = processes.start_wg(
            http_port=http_port,
            config_patch={"sso_providers": [provider], "external_host": "127.0.0.1"},
            env=_authzen_env(pdp_port, resource_search=True),
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(wg.ssh_port, for_process=wg.process)
        url = f"https://127.0.0.1:{wg.http_port}"
        browser, response = _do_oidc_login(url, oidc_port)
        assert response.status_code // 100 == 3

        backend_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(backend_port)
        with _counting_tcp_relay(backend_port) as backend:
            with admin_client(url) as api:
                user = next(u for u in api.get_users() if u.username == "authzen-user")
                role = api.create_role(sdk.RoleDataRequest(name=f"menu-jit-{uuid4()}"))
                api.add_user_role(user.id, role.id)
                api.update_user(
                    user.id,
                    sdk.UserDataRequest(
                        username=user.username,
                        credential_policy=sdk.UserRequireCredentialsPolicy(
                            ssh=[sdk.CredentialKind.WEBUSERAPPROVAL]
                        ),
                    ),
                )
                target = _menu_target(
                    api,
                    role,
                    backend.server_address[1],
                    f"jit-{uuid4()}",
                    require_approval=True,
                )

            with pdp.lock:
                pdp.search_ids = [str(target.id)]
                pdp.decision = True

            stream = create_connection(
                url.replace("https:", "wss:")
                + "/@warpgate/api/auth/web-auth-requests/stream",
                cookie=_cookie_header(browser),
                sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
                timeout=timeout,
            )
            client = processes.start_ssh_client(
                "-tt",
                f"{user.username}@127.0.0.1",
                "-4",
                "-p",
                str(wg.ssh_port),
                "-i",
                "/dev/null",
                "-o",
                "PreferredAuthentications=keyboard-interactive",
                stderr=subprocess.PIPE,
            )
            output = bytearray()

            def read_client():
                while chunk := client.stdout.read1(4096):
                    output.extend(chunk)

            reader = threading.Thread(target=read_client, daemon=True)
            reader.start()
            try:
                auth_request_id = stream.recv()
                approved = browser.post(
                    f"{url}/@warpgate/api/auth/state/{auth_request_id}/approve",
                    json={"scope": "Once"},
                )
                approved.raise_for_status()
                client.stdin.write(b"\r\n")
                client.stdin.flush()
                _wait_for_menu_entry(output, target.name, timeout)
                client.stdin.write(b"\r")
                client.stdin.flush()

                with admin_client(url) as api:
                    pending = wait_for_pending_approval(api, target.name, user.username)
                    if revocation == "local":
                        api.delete_target_role(target.id, role.id)
                    else:
                        with pdp.lock:
                            pdp.decision = False
                    api.approve_session(
                        pending.id,
                        sdk.ApproveSessionRequest(
                            scope=sdk.ApprovalScope.ONCE, target=pending.target
                        ),
                    )

                client.wait(timeout=timeout)
                reader.join(timeout=timeout)
            finally:
                stream.close()
                if client.poll() is None:
                    client.kill()

            client_stderr = client.stderr.read()
            with backend.count_lock:
                backend_dials = backend.connection_count
            with pdp.lock:
                pdp_requests = list(pdp.requests)
                evaluations = [
                    request
                    for request in pdp_requests
                    if request[0] == "/access/v1/evaluation"
                ]
            evidence = (
                f"revocation={revocation!r}, returncode={client.returncode}, "
                f"stdout={bytes(output)!r}, stderr={client_stderr!r}, "
                f"backend_dials={backend_dials}, pdp_requests={pdp_requests!r}"
            )
            assert backend_dials == 0, evidence
            assert len(evaluations) == (1 if revocation == "local" else 2), evidence


def test_disabled_authzen_menu_preserves_admitted_target_during_jit_update(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    timeout,
):
    """Disabled AuthZEN retains the capability admitted before JIT approval."""
    http_port = alloc_port()
    wg = processes.start_wg(http_port=http_port, env={})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    url = f"https://127.0.0.1:{wg.http_port}"

    backend_port = processes.start_ssh_server(
        trusted_keys=[wg_c_ed25519_pubkey.read_text()]
    )
    wait_port(backend_port)
    with (
        _counting_tcp_relay(backend_port) as admitted_backend,
        _counting_tcp_relay(backend_port) as refreshed_backend,
    ):
        admitted_backend_port = admitted_backend.server_address[1]
        updated_backend_port = refreshed_backend.server_address[1]
        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"menu-disabled-{uuid4()}"))
            user = api.create_user(
                sdk.CreateUserRequest(username=f"menu-disabled-{uuid4()}")
            )
            api.add_user_role(user.id, role.id)
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="password")
            )
            target = _menu_target(
                api,
                role,
                admitted_backend_port,
                f"disabled-jit-{uuid4()}",
                require_approval=True,
            )

        client = processes.start_ssh_client(
            "-tt",
            f"{user.username}@127.0.0.1",
            "-4",
            "-p",
            str(wg.ssh_port),
            "-o",
            "PreferredAuthentications=password",
            password="password",
            stderr=subprocess.PIPE,
        )
        output = bytearray()

        def read_client():
            while chunk := client.stdout.read1(4096):
                output.extend(chunk)

        reader = threading.Thread(target=read_client, daemon=True)
        reader.start()
        try:
            _wait_for_menu_entry(output, target.name, timeout)
            client.stdin.write(b"\r")
            client.stdin.flush()

            with admin_client(url) as api:
                pending = wait_for_pending_approval(api, target.name, user.username)
                api.delete_target_role(target.id, role.id)
                options = target.options.actual_instance
                options.port = updated_backend_port
                api.update_target(
                    target.id,
                    sdk.TargetDataRequest(
                        name=target.name,
                        require_approval=True,
                        ticket_requests_disabled=False,
                        ticket_require_approval=False,
                        options=sdk.TargetOptions(options),
                    ),
                )
                api.approve_session(
                    pending.id,
                    sdk.ApproveSessionRequest(
                        scope=sdk.ApprovalScope.ONCE, target=pending.target
                    ),
                )

            client.stdin.write(b"echo disabled-baseline-ok\nexit\n")
            client.stdin.close()
            client.wait(timeout=timeout)
            reader.join(timeout=timeout)
        finally:
            if client.poll() is None:
                client.kill()

        client_stderr = client.stderr.read()
        with admitted_backend.count_lock:
            admitted_backend_dials = admitted_backend.connection_count
        with refreshed_backend.count_lock:
            refreshed_backend_dials = refreshed_backend.connection_count
        evidence = (
            f"returncode={client.returncode}, stdout={bytes(output)!r}, "
            f"stderr={client_stderr!r}, "
            f"admitted_backend_dials={admitted_backend_dials}, "
            f"refreshed_backend_dials={refreshed_backend_dials}, "
            f"admitted_backend_port={admitted_backend_port}, "
            f"updated_backend_port={updated_backend_port}"
        )
        assert b"disabled-baseline-ok" in output, evidence
        assert refreshed_backend_dials == 1, evidence
        assert admitted_backend_dials == 0, evidence


@pytest.mark.parametrize(
    ("second_status", "second_decision", "first_scope", "uses_cached_approval"),
    [
        (200, False, "Once", False),
        (503, True, "Once", False),
        (200, False, "Target", True),
        (200, True, "Target", True),
    ],
    ids=["policy-deny", "pdp-unavailable", "remembered-deny", "remembered-allow"],
)
def test_ssh_authzen_rechecks_fresh_approval_and_rejects_cached_approval(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    timeout,
    second_status,
    second_decision,
    first_scope,
    uses_cached_approval,
):
    http_port = alloc_port()
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=_oidc_user(["ops"]),
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )

    with _mock_pdp() as (pdp, pdp_port):
        wg = processes.start_wg(
            http_port=http_port,
            config_patch={"sso_providers": [provider], "external_host": "127.0.0.1"},
            env=_authzen_env(pdp_port),
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(wg.ssh_port, for_process=wg.process)
        url = f"https://127.0.0.1:{wg.http_port}"
        browser, response = _do_oidc_login(url, oidc_port)
        assert response.status_code // 100 == 3

        backend_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(backend_port)
        with _counting_tcp_relay(backend_port) as backend:
            with admin_client(url) as api:
                # Remembered web approvals are disabled by default.  Enable the
                # grace window explicitly so the Target-scoped first decision
                # can match the second approval-only login.  Both attempts use
                # the same empty stored-credential set and IPv4 loopback below,
                # matching every component of WebApprovalMatchKey.
                api.update_parameters(
                    sdk.ParameterUpdate(web_approval_grace_period_seconds=300)
                )
                assert api.get_parameters().web_approval_grace_period_seconds == 300
                user = next(u for u in api.get_users() if u.username == "authzen-user")
                role = api.create_role(
                    sdk.RoleDataRequest(name=f"authzen-ssh-{uuid4()}")
                )
                api.add_user_role(user.id, role.id)
                api.update_user(
                    user.id,
                    sdk.UserDataRequest(
                        username=user.username,
                        credential_policy=sdk.UserRequireCredentialsPolicy(
                            ssh=[sdk.CredentialKind.WEBUSERAPPROVAL]
                        ),
                    ),
                )
                target = api.create_target(
                    sdk.TargetDataRequest(
                        name=f"ssh-authzen-{uuid4()}",
                        require_approval=False,
                        ticket_requests_disabled=False,
                        ticket_require_approval=False,
                        options=sdk.TargetOptions(
                            sdk.TargetOptionsTargetSSHOptions(
                                kind="Ssh",
                                allow_insecure_algos=False,
                                host="127.0.0.1",
                                port=backend.server_address[1],
                                username="root",
                                auth=sdk.SSHTargetAuth(
                                    sdk.SSHTargetAuthSshTargetPublicKeyAuth(
                                        kind="PublicKey"
                                    )
                                ),
                            )
                        ),
                    )
                )
                api.add_target_role(target.id, role.id)

            stream = create_connection(
                url.replace("https:", "wss:")
                + "/@warpgate/api/auth/web-auth-requests/stream",
                cookie=_cookie_header(browser),
                sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
                timeout=timeout,
            )

            def start_connection():
                return processes.start_ssh_client(
                    f"{user.username}:{target.name}@127.0.0.1",
                    "-4",
                    "-p",
                    str(wg.ssh_port),
                    "-i",
                    "/dev/null",
                    "-o",
                    "PreferredAuthentications=keyboard-interactive",
                    "ls",
                    "/bin/sh",
                    stderr=subprocess.PIPE,
                )

            def connect_with_fresh_approval(scope="Once"):
                previous_session_ids = _ssh_session_ids(url, user.username)
                client = start_connection()
                auth_request_id = stream.recv()
                state = browser.get(
                    f"{url}/@warpgate/api/auth/state/{auth_request_id}"
                )
                state.raise_for_status()
                state_body = state.json()
                assert state_body["protocol"] == "SSH"
                approved = browser.post(
                    f"{url}/@warpgate/api/auth/state/{auth_request_id}/approve",
                    json={"scope": scope},
                )
                approved.raise_for_status()
                client.stdin.write(b"\r\n")
                stdout, stderr = client.communicate(timeout=timeout)
                session_id = _wait_for_new_ssh_session_id(
                    url, user.username, previous_session_ids, timeout
                )
                assert session_id == str(state_body["id"])
                return session_id, client.returncode, stdout, stderr

            try:
                first_session_id, first_code, first_stdout, _ = (
                    connect_with_fresh_approval(first_scope)
                )
                assert first_code == 0
                assert first_stdout == b"/bin/sh\n"
                with backend.count_lock:
                    assert backend.connection_count == 1

                with pdp.lock:
                    pdp.status = second_status
                    pdp.decision = second_decision

                # Required AuthZEN must request fresh approval even when a prior
                # target-scoped approval would normally match the cache.
                second_session_id, second_code, _, _ = connect_with_fresh_approval()
                assert (second_code == 0) == (second_status == 200 and second_decision)
                assert second_session_id != first_session_id
            finally:
                stream.close()

            with backend.count_lock:
                assert backend.connection_count == (2 if second_status == 200 and second_decision else 1)

            with admin_client(url) as api:
                ssh_sessions = [
                    session
                    for session in api.get_sessions(username=user.username).items
                    if session.protocol == "SSH"
                ]
            assert len(ssh_sessions) == 2
            assert len({session.id for session in ssh_sessions}) == 2

        expected_request = (
            "/access/v1/evaluation",
            {
                "subject": {
                    "type": "user",
                    "id": "authzen-sub",
                    "properties": {
                        "issuer": f"http://localhost:{oidc_port}",
                        "groups": ["ops"],
                    },
                },
                "action": {"name": "connect"},
                "resource": {
                    "type": "target",
                    "id": str(target.id),
                    "properties": {"protocol": "ssh"},
                },
            },
            "Bearer test-token",
        )
        with pdp.lock:
            expected_requests = [
                expected_request,
                expected_request,
            ]
            assert pdp.requests == expected_requests

        if second_status == 200 and second_decision:
            _assert_authzen_audit(url, decision="allowed")
        elif uses_cached_approval:
            _assert_authzen_audit(url, decision="denied")
        elif second_status == 200:
            _assert_authzen_audit(url, decision="denied")
        else:
            _assert_authzen_audit(url, operational_reason="policy evaluation failed")
