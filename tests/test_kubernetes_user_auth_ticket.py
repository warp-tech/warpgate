"""Kubernetes tickets route without a target selector or additional credentials."""

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import time
from urllib.parse import urlparse
from uuid import uuid4

import pytest
import requests
import yaml

from .api_client import admin_client, sdk
from .util import alloc_port, poll, wait_port


def target_request(name, port, token="upstream-token", impersonation=sdk.KubernetesImpersonation.OFF):
    return sdk.TargetDataRequest(
        name=name,
        require_approval=False,
        ticket_requests_disabled=False,
        ticket_require_approval=False,
        options=sdk.TargetOptions(sdk.TargetOptionsTargetKubernetesOptions(
            kind="Kubernetes",
            cluster_url=f"http://127.0.0.1:{port}",
            tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
            impersonation=impersonation,
            auth=sdk.KubernetesTargetAuth(
                sdk.KubernetesTargetAuthKubernetesTargetTokenAuth(
                    kind="Token", token=token,
                ),
            ),
        )),
    )


def create_target(api, port):
    return api.create_target(target_request(f"k8s-ticket-{uuid4()}", port))


@pytest.fixture
def ticket_setup(shared_wg, echo_server_port):
    with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
        # No roles, password, API token or certificate: only the ticket grants access.
        user = api.create_user(sdk.CreateUserRequest(username=f"ticket-{uuid4()}"))
        target = create_target(api, echo_server_port)
        yield api, user, target


def create_ticket(setup, **kwargs):
    api, user, target = setup
    return api.create_ticket(sdk.CreateTicketRequest(
        username=user.username, target_name=target.name, **kwargs,
    ))


def bearer_request(wg, token, path, **kwargs):
    return requests.get(
        f"https://localhost:{wg.kubernetes_port}{path}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False, timeout=10, **kwargs,
    )


def request(wg, secret, path="/api", **kwargs):
    return bearer_request(wg, f"ticket-{secret}", path, **kwargs)


def upstream_authorization(response):
    """The credential Warpgate presented to the cluster, as echoed back by it."""
    assert response.status_code == 200, response.text
    return {k.lower(): v for k, v in response.json()["headers"]}["authorization"]


def login(wg, api, user):
    """Sets a password for `user` and returns a logged-in browser session."""
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
    session = requests.Session()
    session.verify = False
    response = session.post(f"https://localhost:{wg.http_port}/@warpgate/api/auth/login", json={
        "username": user.username, "password": "123",
    }, timeout=10)
    response.raise_for_status()
    return session


def create_api_token(session, wg):
    response = session.post(f"https://localhost:{wg.http_port}/@warpgate/api/profile/api-tokens", json={
        "label": f"kubernetes-{uuid4()}",
        "expiry": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    }, timeout=10)
    response.raise_for_status()
    return response.json()["secret"]


def role_access_token(wg, api, user, target):
    """Grants `user` the target through a new role; returns the role and an API token."""
    role = api.create_role(sdk.RoleDataRequest(name=f"k8s-role-{uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.add_target_role(target.id, role.id)
    with login(wg, api, user) as session:
        return role, create_api_token(session, wg)


def target_sessions(api, user):
    sessions = api.get_sessions(username=user.username).items
    return [target_session for s in sessions for target_session in s.target_sessions]


def uses_left(setup, ticket):
    return next(t.uses_left for t in setup[0].get_tickets() if t.id == ticket.ticket.id)


def open_kubernetes_session_id(api, username):
    return next(
        s.id for s in api.get_sessions(username=username).items
        if s.protocol == "Kubernetes" and s.ended is None
    )


def test_ticket_selects_target_and_shares_one_use(shared_wg, ticket_setup):
    ticket = create_ticket(ticket_setup, number_of_uses=1)
    paths = ["/", "/api", "/apis", "/version", "/api/v1/pods?limit=1"] * 3
    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(lambda path: request(shared_wg, ticket.secret, path), paths))
    for response, path in zip(responses, paths):
        assert response.status_code == 200, response.text
        assert response.json()["path"] == path.split("?")[0]
        assert upstream_authorization(response) == "Bearer upstream-token"
    assert responses[4].json()["args"] == {"limit": "1"}
    assert uses_left(ticket_setup, ticket) == 0
    sessions = ticket_setup[0].get_sessions(username=ticket_setup[1].username).items
    recorded = [
        target_session for session in sessions
        for target_session in session.target_sessions
        if target_session.ticket_id == ticket.ticket.id
    ]
    assert len(recorded) == 1
    assert recorded[0].target_id == ticket_setup[2].id

    # URL components and query parameters cannot override the ticket's target.
    response = request(shared_wg, ticket.secret, "/admin/api?warpgate-target=admin")
    assert response.status_code == 200
    assert response.json()["path"] == "/admin/api"

    # Another ticket for the same user/target/IP must open its own session.
    exhausted = create_ticket(ticket_setup, number_of_uses=0)
    assert request(shared_wg, exhausted.secret).status_code == 401
    second = create_ticket(ticket_setup, number_of_uses=1)
    assert request(shared_wg, second.secret).status_code == 200
    assert uses_left(ticket_setup, second) == 0


def test_impersonation_modes(shared_wg, ticket_setup, echo_server_port):
    api, user, target = ticket_setup
    ticket = create_ticket(ticket_setup)
    modes = sdk.KubernetesImpersonation
    for mode, expected in [
        (modes.OFF, {}),
        (modes.ALLOWALL, {"impersonate-user": "root", "impersonate-group": "devs"}),
        (modes.WARPGATEUSERNAME, {"impersonate-user": user.username}),
        # No SSO login granted this user's role. It has no recorded groups
        (modes.WARPGATEUSERNAMEANDSSOGROUPS, {"impersonate-user": user.username}),
    ]:
        api.update_target(target.id, target_request(target.name, echo_server_port, impersonation=mode))
        response = requests.get(
            f"https://localhost:{shared_wg.kubernetes_port}/api",
            headers={
                "Authorization": f"Bearer ticket-{ticket.secret}",
                "Impersonate-User": "root",
                "Impersonate-Group": "devs",
            },
            verify=False, timeout=10,
        )
        assert response.status_code == 200, response.text
        sent = {k.lower(): v for k, v in response.json()["headers"]}
        assert {k: v for k, v in sent.items() if k.startswith("impersonate-")} == expected


def test_impersonation_with_roles(shared_wg, ticket_setup, echo_server_port):
    api, user, target = ticket_setup
    role, token = role_access_token(shared_wg, api, user, target)
    # A role without access to this target is forwarded too. The cluster's
    # RBAC decides what the group may do there
    elsewhere = api.create_role(sdk.RoleDataRequest(name=f"k8s-other-{uuid4()}"))
    api.add_user_role(user.id, elsewhere.id)
    api.update_target(target.id, target_request(
        target.name, echo_server_port,
        impersonation=sdk.KubernetesImpersonation.WARPGATEUSERNAMEANDROLES,
    ))
    response = requests.get(
        f"https://localhost:{shared_wg.kubernetes_port}/{target.name}/api",
        headers={
            "Authorization": f"Bearer {token}",
            "Impersonate-User": "root",
            "Impersonate-Group": "system:masters",
        },
        verify=False, timeout=10,
    )
    assert response.status_code == 200, response.text
    # The echo server is WSGI, which joins repeated headers with a comma
    sent = {k.lower(): sorted(v.split(",")) for k, v in response.json()["headers"] if k.lower().startswith("impersonate-")}
    assert sent == {
        "impersonate-group": sorted([role.name, elsewhere.name]),
        "impersonate-user": [user.username],
    }


def test_ticket_revocation_applies_to_cached_session(shared_wg, ticket_setup):
    ticket = create_ticket(ticket_setup)
    assert request(shared_wg, ticket.secret).status_code == 200
    assert uses_left(ticket_setup, ticket) is None
    ticket_setup[0].delete_ticket(ticket.ticket.id)
    assert request(shared_wg, ticket.secret).status_code == 401


def test_target_credential_change_applies_to_cached_session(
    shared_wg, ticket_setup, echo_server_port,
):
    api, _, target = ticket_setup
    ticket = create_ticket(ticket_setup)

    assert upstream_authorization(request(shared_wg, ticket.secret)) == "Bearer upstream-token"
    api.update_target(target.id, target_request(target.name, echo_server_port, "rotated-token"))
    assert upstream_authorization(request(shared_wg, ticket.secret)) == "Bearer rotated-token"


def test_recreated_target_is_not_served_by_the_old_session(
    shared_wg, ticket_setup, echo_server_port,
):
    api, user, target = ticket_setup
    # Deleting a target deletes its tickets, so only a role-based session can outlive it
    role, token = role_access_token(shared_wg, api, user, target)

    def get():
        return bearer_request(shared_wg, token, f"/{target.name}/api")

    assert upstream_authorization(get()) == "Bearer upstream-token"

    api.delete_target(target.id)
    recreated = api.create_target(target_request(target.name, echo_server_port, "rotated-token"))
    api.add_target_role(recreated.id, role.id)

    assert upstream_authorization(get()) == "Bearer rotated-token"
    assert {t.target_id for t in target_sessions(api, user)} == {target.id, recreated.id}


def test_renamed_target_keeps_its_session_under_the_new_name(
    shared_wg, ticket_setup, echo_server_port,
):
    api, user, target = ticket_setup
    # Tickets identify their target by id, so a rename only affects requests routed by name
    _, token = role_access_token(shared_wg, api, user, target)

    def get(name):
        return bearer_request(shared_wg, token, f"/{name}/api")

    assert get(target.name).status_code == 200
    renamed = f"k8s-renamed-{uuid4()}"
    api.update_target(target.id, target_request(renamed, echo_server_port))

    assert get(target.name).status_code == 404
    assert get(renamed).status_code == 200
    assert [t.target_id for t in target_sessions(api, user)] == [target.id]


def test_disabling_recording_ends_a_live_api_recording(processes, echo_server_port):
    # Recording is a global setting, so this test runs its own instance
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.kubernetes_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = api.create_user(sdk.CreateUserRequest(username=f"ticket-{uuid4()}"))
        ticket = create_ticket((api, user, create_target(api, echo_server_port)))

        assert request(wg, ticket.secret).status_code == 200
        (session,) = api.get_sessions(username=user.username).items
        (recording,) = api.get_session_recordings(session.id)
        assert not recording.ended

        api.update_parameters(sdk.ParameterUpdate(recordings_enable=False))

        # The session rechecks the setting only every few seconds
        def ended():
            assert request(wg, ticket.secret).status_code == 200
            return api.get_recording(recording.id).ended

        assert poll(ended, deadline_s=30), "still recording"
        assert len(api.get_session_recordings(session.id)) == 1


def test_api_recording_index_locates_each_exchange(shared_wg, ticket_setup):
    api, user, _ = ticket_setup
    ticket = create_ticket(ticket_setup)
    paths = ["/api", "/apis", "/version"] * 4
    # Concurrent requests contend for the recorder's lock
    with ThreadPoolExecutor(max_workers=8) as pool:
        for response in pool.map(lambda path: request(shared_wg, ticket.secret, path), paths):
            assert response.status_code == 200, response.text
    # A concurrent first request can open a session of its own, which is deleted
    # once it finds that another request has claimed the ticket
    def only_session():
        sessions = api.get_sessions(username=user.username).items
        return len(sessions) == 1 and sessions

    (session,) = poll(only_session)
    (recording,) = api.get_session_recordings(session.id)
    url =f"https://localhost:{shared_wg.http_port}/@warpgate/admin/api/recordings/{recording.id}"

    def get(file, **headers):
        return requests.get(
            f"{url}/{file}",
            headers={"X-Warpgate-Token": "token-value", **headers},
            verify=False, timeout=10,
        )

    # The recording is live, and its files are flushed every few seconds
    def index():
        text = get("index").text
        return text.count("\n") == len(paths) and [json.loads(line) for line in text.splitlines()]

    entries = poll(index)
    assert entries, "index not written"
    summary = ("timestamp", "request_method", "request_path", "response_status")
    for entry in entries:
        last = entry["offset"] + entry["length"] - 1
        response = get("data", Range=f"bytes={entry['offset']}-{last}")
        assert response.status_code == 206, response.status_code
        line = json.loads(response.text)
        assert [line[k] for k in summary] == [entry[k] for k in summary]
    assert sorted(urlparse(e["request_path"]).path for e in entries) == sorted(paths)


@pytest.mark.asyncio
async def test_api_recording_omits_sensitive_bodies(shared_wg, ticket_setup):
    """Secrets, TokenRequests and TokenReviews record metadata only, never bodies."""
    import aiohttp
    from aiohttp import web

    secret_marker = "super-secret-payload-value"
    pod_marker = "visible-pod-payload"

    async def upstream(req):
        await req.read()
        marker = pod_marker if req.path.endswith("/pods") else secret_marker
        return web.json_response({"path": req.path, "marker": marker})

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", upstream)
    runner = web.AppRunner(app)
    await runner.setup()
    port = alloc_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup)
        sensitive = [
            ("POST", "/api/v1/namespaces/default/secrets", {"data": {"k": secret_marker}}),
            ("GET", "/api/v1/namespaces/default/secrets/db-creds", None),
            ("GET", "/api/v1/secrets", None),
            ("POST", "/api/v1/namespaces/default/serviceaccounts/app/token", {"spec": {"token": secret_marker}}),
            ("POST", "/apis/authentication.k8s.io/v1/tokenreviews", {"spec": {"token": secret_marker}}),
        ]
        control = ("GET", "/api/v1/namespaces/default/pods", None)
        calls = sensitive + [control]

        async with aiohttp.ClientSession(
            headers={"Authorization": f"Bearer ticket-{ticket.secret}"}
        ) as client:
            for method, path, payload in calls:
                async with client.request(
                    method,
                    f"https://localhost:{shared_wg.kubernetes_port}{path}",
                    json=payload,
                    ssl=False,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    assert resp.status == 200, await resp.text()
                    data = await resp.json()
                    expected_marker = pod_marker if path.endswith("/pods") else secret_marker
                    assert data["marker"] == expected_marker

        (session,) = api.get_sessions(username=user.username).items
        (recording,) = api.get_session_recordings(session.id)
        url = f"https://localhost:{shared_wg.http_port}/@warpgate/admin/api/recordings/{recording.id}"

        def get(file, **headers):
            return requests.get(
                f"{url}/{file}",
                headers={"X-Warpgate-Token": "token-value", **headers},
                verify=False,
                timeout=10,
            )

        def index():
            text = get("index").text
            return text.count("\n") == len(calls) and [
                json.loads(line) for line in text.splitlines()
            ]

        entries = poll(index)
        assert entries, "index not written"

        sensitive_paths = {path for _, path, _ in sensitive}
        for entry in entries:
            last = entry["offset"] + entry["length"] - 1
            resp = get("data", Range=f"bytes={entry['offset']}-{last}")
            assert resp.status_code == 206, resp.status_code
            line = json.loads(resp.text)
            path = urlparse(line["request_path"]).path
            if path in sensitive_paths:
                assert line["request_body"] == "", path
                assert line["response_body"] == [], path
            else:
                decoded = json.loads(bytes(line["response_body"]).decode())
                assert decoded["marker"] == pod_marker

        full_data = get("data").text
        assert secret_marker not in full_data
        assert base64.b64encode(secret_marker.encode()).decode() not in full_data
    finally:
        await runner.cleanup()


def test_kubectl_with_targetless_ticket_kubeconfig(shared_wg, ticket_setup, tmp_path):
    ticket = create_ticket(ticket_setup, number_of_uses=1)
    config = tmp_path / "warpgate-kubeconfig.yaml"
    config.write_text(yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "warpgate", "cluster": {
            "server": f"https://localhost:{shared_wg.kubernetes_port}",
            "insecure-skip-tls-verify": True,
        }}],
        "users": [{"name": "ticket", "user": {"token": f"ticket-{ticket.secret}"}}],
        "contexts": [{"name": "ticket", "context": {"cluster": "warpgate", "user": "ticket"}}],
        "current-context": "ticket",
    }))
    result = subprocess.run(
        ["kubectl", "--kubeconfig", str(config), "get", "--raw=/version"],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["path"] == "/version"
    assert uses_left(ticket_setup, ticket) == 0


def test_normal_api_token_cannot_join_ticket_session(shared_wg, ticket_setup):
    api, user, target = ticket_setup
    ticket = create_ticket(ticket_setup)
    assert request(shared_wg, ticket.secret).status_code == 200
    with login(shared_wg, api, user) as session:
        token = create_api_token(session, shared_wg)

    def normal_request(path):
        return bearer_request(shared_wg, token, path)

    # Same identity and IP as the ticket, but no role grants normal access.
    assert normal_request(f"/{target.name}/api").status_code == 403
    role = api.create_role(sdk.RoleDataRequest(name=f"k8s-role-{uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.add_target_role(target.id, role.id)
    response = normal_request(f"/{target.name}/api/v1/pods")
    assert response.status_code == 200, response.text
    assert response.json()["path"] == "/api/v1/pods"
    assert normal_request("/api").status_code == 404


def test_ticket_expiry_applies_to_cached_session(shared_wg, ticket_setup):
    expiry = datetime.now(timezone.utc) + timedelta(seconds=3)
    ticket = create_ticket(ticket_setup, expiry=expiry)
    assert request(shared_wg, ticket.secret).status_code == 200
    time.sleep(max(0, (expiry - datetime.now(timezone.utc)).total_seconds()) + 0.1)
    assert request(shared_wg, ticket.secret).status_code == 401


def test_ticket_rechecks_user_ip_restrictions(shared_wg, ticket_setup):
    api, user, _ = ticket_setup
    ticket = create_ticket(ticket_setup)
    assert request(shared_wg, ticket.secret).status_code == 200
    api.update_user(user.id, sdk.UserDataRequest(
        username=user.username, allowed_ip_ranges=["192.0.2.0/24"],
    ))
    assert request(shared_wg, ticket.secret).status_code == 401


def test_non_kubernetes_ticket_is_not_spent(shared_wg, ticket_setup):
    api, user, _ = ticket_setup
    target = api.create_target(sdk.TargetDataRequest(
        name=f"http-ticket-{uuid4()}",
        require_approval=False,
        ticket_requests_disabled=False,
        ticket_require_approval=False,
        options=sdk.TargetOptions(sdk.TargetOptionsTargetHTTPOptions(
            kind="Http", url="http://127.0.0.1:1", headers={},
            tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
        )),
    ))
    ticket = create_ticket((api, user, target), number_of_uses=1)
    assert request(shared_wg, ticket.secret).status_code == 401
    assert uses_left(ticket_setup, ticket) == 1


def test_ticket_session_lifetime_is_enforced(processes, echo_server_port):
    wg = processes.start_wg(config_patch={"kubernetes": {"session_max_age": "1s"}})
    wait_port(wg.kubernetes_port, for_process=wg.process, recv=False)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = api.create_user(sdk.CreateUserRequest(username=f"ticket-{uuid4()}"))
        setup = api, user, create_target(api, echo_server_port)
        ticket = create_ticket(setup, number_of_uses=2)
        assert request(wg, ticket.secret).status_code == 200
        assert uses_left(setup, ticket) == 1
        time.sleep(1.1)
        assert request(wg, ticket.secret).status_code == 200
        assert uses_left(setup, ticket) == 0
        time.sleep(1.1)
        assert request(wg, ticket.secret).status_code == 401


@pytest.mark.asyncio
async def test_ticket_websocket_uses_same_session(shared_wg, ticket_setup):
    import aiohttp

    runner, port = await _run_echo_and_watch_upstream()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup, number_of_uses=1)
        async with aiohttp.ClientSession(headers={
            "Authorization": f"Bearer ticket-{ticket.secret}",
        }) as session:
            url = f"https://localhost:{shared_wg.kubernetes_port}"
            async with session.get(f"{url}/api", ssl=False) as response:
                assert response.status == 200
            async with session.ws_connect(
                f"{url}/socket", ssl=False, protocols=["v4.channel.k8s.io"],
            ) as ws:
                await ws.send_str("ticket websocket")
                assert (await ws.receive(timeout=5)).data == "ticket websocket"
        assert uses_left(setup, ticket) == 0
    finally:
        await runner.cleanup()


async def _run_echo_and_watch_upstream():
    """Start an echo/watch mock; the caller must clean up its runner."""
    from aiohttp import web

    async def upstream(req):
        assert req.headers["Authorization"] == "Bearer upstream-token"
        if req.query.get("watch") == "true":
            resp = web.StreamResponse(headers={"Transfer-Encoding": "chunked"})
            await resp.prepare(req)
            try:
                while True:
                    await resp.write(b'{"type":"ADDED"}\n')
                    await asyncio.sleep(0.5)
            except (ConnectionResetError, asyncio.CancelledError):
                pass
            return resp
        if req.path == "/api":
            return web.json_response({})
        ws = web.WebSocketResponse(protocols=["v4.channel.k8s.io"])
        await ws.prepare(req)
        async for message in ws:
            await ws.send_str(message.data)
        return ws

    app = web.Application()
    app.router.add_get("/{path:.*}", upstream)
    runner = web.AppRunner(app)
    await runner.setup()
    port = alloc_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    return runner, port


async def _read_to_end(response):
    """Reads a response body until EOF; a truncated body counts as ended."""
    import aiohttp

    try:
        await response.content.read()
    except aiohttp.ClientPayloadError:
        pass


@pytest.mark.asyncio
async def test_admin_close_session_ends_websocket(shared_wg, ticket_setup):
    """Admin close must end an open Kubernetes websocket."""
    import aiohttp

    runner, port = await _run_echo_and_watch_upstream()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup, number_of_uses=1)
        async with aiohttp.ClientSession(headers={
            "Authorization": f"Bearer ticket-{ticket.secret}",
        }) as session:
            url = f"https://localhost:{shared_wg.kubernetes_port}"
            async with session.ws_connect(
                f"{url}/socket", ssl=False, protocols=["v4.channel.k8s.io"],
            ) as ws:
                await ws.send_str("still alive")
                assert (await ws.receive(timeout=5)).data == "still alive"

                api.close_session(open_kubernetes_session_id(api, user.username))

                closed = await ws.receive(timeout=15)
                assert closed.type in (
                    aiohttp.WSMsgType.CLOSE,
                    aiohttp.WSMsgType.CLOSED,
                    aiohttp.WSMsgType.CLOSING,
                    aiohttp.WSMsgType.ERROR,
                ), closed
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_admin_close_session_ends_websocket_stalled_on_upstream_rejection(
    shared_wg, ticket_setup
):
    """Admin close must interrupt a stalled upstream rejection body."""
    import aiohttp
    from aiohttp import web

    received = asyncio.Event()
    release = asyncio.Event()

    async def upstream(req):
        assert req.headers["Authorization"] == "Bearer upstream-token"
        # Stall a rejected response after its first chunk.
        resp = web.StreamResponse(
            status=403, headers={"Transfer-Encoding": "chunked"}
        )
        await resp.prepare(req)
        await resp.write(b'{"message":"forbidden')
        received.set()
        await release.wait()
        await resp.write(b'"}')
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_get("/{path:.*}", upstream)
    runner = web.AppRunner(app)
    await runner.setup()
    port = alloc_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup, number_of_uses=1)
        async with aiohttp.ClientSession(headers={
            "Authorization": f"Bearer ticket-{ticket.secret}",
        }) as session:
            url = f"https://localhost:{shared_wg.kubernetes_port}"
            # The upgrade request ws_connect sends; ws_connect itself raises on
            # the non-101 status line and never reads the forwarded body.
            async with session.get(f"{url}/socket", ssl=False, headers={
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
                "Sec-WebSocket-Protocol": "v4.channel.k8s.io",
            }) as response:
                assert response.status == 403
                await asyncio.wait_for(received.wait(), timeout=10)

                api.close_session(open_kubernetes_session_id(api, user.username))

                await asyncio.wait_for(_read_to_end(response), timeout=15)
    finally:
        release.set()
        await runner.cleanup()


@pytest.mark.asyncio
async def test_admin_close_session_ends_watch_stream(shared_wg, ticket_setup):
    """Admin close must end an open watch stream."""
    import aiohttp

    runner, port = await _run_echo_and_watch_upstream()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup, number_of_uses=1)
        async with aiohttp.ClientSession(headers={
            "Authorization": f"Bearer ticket-{ticket.secret}",
        }) as session:
            url = f"https://localhost:{shared_wg.kubernetes_port}"
            async with session.get(
                f"{url}/api/v1/pods?watch=true", ssl=False
            ) as response:
                assert response.status == 200
                # At least one chunk, so the stream is genuinely open before
                # the session is closed.
                chunk = await asyncio.wait_for(
                    response.content.readline(), timeout=5
                )
                assert b"ADDED" in chunk

                api.close_session(open_kubernetes_session_id(api, user.username))

                await asyncio.wait_for(_read_to_end(response), timeout=15)
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path", [
    # Audited: emits a pod-created event.
    ("POST", "/api/v1/namespaces/default/pods"),
    # Not audited.
    ("DELETE", "/api/v1/namespaces/default/pods/created"),
])
async def test_admin_close_session_lets_a_dispatched_write_finish(
    shared_wg, ticket_setup, method, path
):
    """A dispatched write must receive its full response across a close."""
    import aiohttp
    from aiohttp import web

    received = asyncio.Event()
    release = asyncio.Event()
    body = b'{"kind":"Pod","metadata":{"name":"created"}}'

    async def upstream(req):
        await req.read()
        resp = web.StreamResponse(status=201, headers={"Transfer-Encoding": "chunked"})
        await resp.prepare(req)
        await resp.write(body[:10])
        received.set()
        await release.wait()
        await resp.write(body[10:])
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_route(method, "/{path:.*}", upstream)
    runner = web.AppRunner(app)
    await runner.setup()
    port = alloc_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup, number_of_uses=1)
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "created"},
            "spec": {"containers": [{"name": "c", "image": "busybox"}]},
        }
        async with aiohttp.ClientSession(headers={
            "Authorization": f"Bearer ticket-{ticket.secret}",
        }) as session:
            url = f"https://localhost:{shared_wg.kubernetes_port}"

            async def create():
                async with session.request(
                    method, f"{url}{path}", json=pod, ssl=False
                ) as response:
                    return response.status, await response.read()

            creating = asyncio.create_task(create())
            await asyncio.wait_for(received.wait(), timeout=10)
            api.close_session(open_kubernetes_session_id(api, user.username))
            release.set()
            status, data = await asyncio.wait_for(creating, timeout=15)
            assert status == 201
            assert data == body
    finally:
        release.set()
        await runner.cleanup()


def test_admin_close_session_admits_a_fresh_session(shared_wg, ticket_setup):
    """The next request must open a fresh session after admin close."""
    api, user, _ = ticket_setup
    ticket = create_ticket(ticket_setup)  # unlimited uses

    assert request(shared_wg, ticket.secret).status_code == 200
    first_id = open_kubernetes_session_id(api, user.username)

    api.close_session(first_id)

    assert request(shared_wg, ticket.secret).status_code == 200
    second_id = open_kubernetes_session_id(api, user.username)

    assert second_id != first_id
    closed_session = next(
        s for s in api.get_sessions(username=user.username).items if s.id == first_id
    )
    assert closed_session.ended is not None


def test_admin_close_session_ends_a_web_approval_wait(shared_wg, ticket_setup):
    """An API-token request waiting for web approval must return 401 on close."""
    api, user, target = ticket_setup
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
    api.update_user(user.id, sdk.UserDataRequest(
        username=user.username,
        credential_policy=sdk.UserRequireCredentialsPolicy(
            kubernetes=[sdk.CredentialKind.WEBUSERAPPROVAL],
        ),
    ))
    role = api.create_role(sdk.RoleDataRequest(name=f"k8s-role-{uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.add_target_role(target.id, role.id)

    session = requests.Session()
    session.verify = False
    try:
        url = f"https://localhost:{shared_wg.http_port}/@warpgate/api"
        session.post(f"{url}/auth/login", json={
            "username": user.username, "password": "123",
        }, timeout=10).raise_for_status()
        token_response = session.post(f"{url}/profile/api-tokens", json={
            "label": "web-approval-close",
            "expiry": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        }, timeout=10)
        token_response.raise_for_status()
        headers = {"Authorization": f"Bearer {token_response.json()['secret']}"}

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                requests.get,
                f"https://localhost:{shared_wg.kubernetes_port}/{target.name}/api",
                headers=headers, verify=False, timeout=30,
            )

            # Wait until the Kubernetes request is held for web approval.
            deadline = time.monotonic() + 10
            pending = False
            while time.monotonic() < deadline:
                r = session.get(f"{url}/auth/web-auth-requests", timeout=10)
                r.raise_for_status()
                if any(s["protocol"] == "Kubernetes" for s in r.json()):
                    pending = True
                    break
                time.sleep(0.2)
            assert pending, "request never became a pending web approval"
            assert not future.done(), (
                "request must be held for web approval, not already through"
            )

            api.close_session(open_kubernetes_session_id(api, user.username))

            response = future.result(timeout=15)
            assert response.status_code == 401
    finally:
        session.close()


@pytest.mark.asyncio
async def test_websocket_without_subprotocol_is_proxied(shared_wg, ticket_setup):
    """Some clients open exec/attach websockets without offering a
    subprotocol; the API server then uses the original channel.k8s.io
    framing, so Warpgate must proxy the upgrade rather than reject it."""
    import aiohttp
    from aiohttp import web

    offered = []

    async def upstream(req):
        if req.path == "/api":
            return web.json_response({})
        offered.append(req.headers.get("Sec-WebSocket-Protocol"))
        ws = web.WebSocketResponse(protocols=["v4.channel.k8s.io"])
        if offered[-1] is None:
            # What the API server sends when offered no subprotocol.
            ws.headers["Sec-WebSocket-Protocol"] = ""
        await ws.prepare(req)
        async for message in ws:
            await ws.send_str(message.data)
        return ws

    app = web.Application()
    app.router.add_get("/{path:.*}", upstream)
    runner = web.AppRunner(app)
    await runner.setup()
    port = alloc_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    try:
        api, user, _ = ticket_setup
        setup = api, user, create_target(api, port)
        ticket = create_ticket(setup)
        async with aiohttp.ClientSession(headers={
            "Authorization": f"Bearer ticket-{ticket.secret}",
        }) as session:
            url = f"https://localhost:{shared_wg.kubernetes_port}"
            async with session.ws_connect(f"{url}/socket", ssl=False) as ws:
                await ws.send_str("no subprotocol")
                assert (await ws.receive(timeout=5)).data == "no subprotocol"
        assert offered == [None]
    finally:
        await runner.cleanup()
