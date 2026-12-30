from uuid import uuid4
import http.server
import json
import os
import paramiko
import requests
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import pytest
from textwrap import dedent

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .util import read_until, wait_port, alloc_port


common_args = [
    "-i",
    "/dev/null",
    "-o",
    "PreferredAuthentications=password",
]


def echo_through(processes, wg, user, target, timeout, *ssh_args):
    """Runs `echo` on the target through Warpgate and reports whether its
    output came back"""
    client = processes.start_ssh_client(
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        *common_args,
        *ssh_args,
        "echo", "123",
        password="123",
    )
    stdout, _ = client.communicate(timeout=timeout)
    return stdout == b"123\n"


def setup_user_and_target(
    processes: ProcessManager,
    wg: WarpgateProcess,
    warpgate_client_key,
    extra_config='',
    *,
    ssh_port=None,
    host="localhost",
    username="root",
    auth=None,
    jump_host=None,
):
    if ssh_port is None:
        ssh_port = processes.start_ssh_server(
            trusted_keys=[warpgate_client_key.read_text()],
            extra_config=extra_config,
        )
        wait_port(ssh_port)

    url = f"https://localhost:{wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"),
        )
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        api.create_public_key_credential(
            user.id,
            sdk.NewPublicKeyCredential(
                label="Public Key",
                openssh_public_key=open("ssh-keys/id_ed25519.pub").read().strip(),
            ),
        )
        api.add_user_role(user.id, role.id)
        ssh_target = api.create_target(
            sdk.TargetDataRequest(
                name=f"ssh-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host=host,
                        port=ssh_port,
                        username=username,
                        auth=auth
                        or sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                        jump_host=jump_host,
                    )
                ),
            )
        )
        api.add_target_role(ssh_target.id, role.id)
        return user, ssh_target


class UnansweringForwardTarget(paramiko.ServerInterface):
    """SSH target that accepts a shell and never answers a forwarding
    request. It holds the request until the peer drops the connection"""

    def __init__(self):
        self.shell_requested = threading.Event()
        self.forward_requested = threading.Event()
        self.abandoned = threading.Event()
        self.connection = None
        self.transport = None
        self.listener = socket.create_server(("127.0.0.1", 0))
        # The accepting thread exits if nothing connects
        self.listener.settimeout(60)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            self.connection, _ = self.listener.accept()
        except OSError:
            return
        self.transport = paramiko.Transport(self.connection)
        self.transport.add_server_key(
            paramiko.Ed25519Key.from_private_key_file("ssh-keys/id_ed25519")
        )
        self.transport.start_server(server=self)

    def close(self):
        self.listener.close()
        if self.connection:
            # Closing alone does not wake a thread blocked in recv()
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self.transport:
            self.transport.close()

    def _hold_until_abandoned(self):
        self.forward_requested.set()
        # paramiko runs this callback on its reader thread, so nothing else
        # reads the connection. paramiko sets a short timeout on the socket,
        # so recv() is retried
        while True:
            try:
                if not self.connection.recv(4096):
                    break
            except socket.timeout:
                continue
            except OSError:
                break
        self.abandoned.set()

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_requested.set()
        return True

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self._hold_until_abandoned()
        return paramiko.OPEN_FAILED_CONNECT_FAILED

    def check_port_forward_request(self, address, port):
        self._hold_until_abandoned()
        return False


class Test:
    def test_stdout_stderr(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "sh",
            "-c",
            '"echo -n stdout; echo -n stderr >&2"',
            password="123",
            stderr=subprocess.PIPE,
        )

        stdout, stderr = ssh_client.communicate(timeout=timeout)
        assert b"stdout" == stdout
        assert stderr.endswith(b"stderr")

    def test_pty(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-tt",
            *common_args,
            "echo",
            "hello",
            password="123",
        )

        output = ssh_client.communicate(timeout=timeout)[0]
        assert ssh_target.name.encode() in output
        assert b"hello\r\n" in output

    # https://github.com/warp-tech/warpgate/issues/1375
    def test_pipelined_channel_requests_get_one_reply_each(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey, shared_wg
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        # ssh sends x11-req, pty-req and exec back to back and matches the
        # replies by position. Without xauth, -Y sends made-up X11 auth data,
        # so no X server is needed.
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-vv",
            "-tt",
            "-Y",
            "-o",
            "XAuthLocation=/nonexistent",
            *common_args,
            "echo",
            "hello",
            password="123",
            stderr=subprocess.PIPE,
            env={**os.environ, "DISPLAY": "localhost:99"},
        )

        stdout, stderr = ssh_client.communicate(timeout=timeout)
        assert b"hello\r\n" in stdout
        for request in [b"X11 forwarding", b"PTY allocation", b"exec"]:
            assert stderr.count(request + b" request accepted") == 1, stderr

    def test_refused_subsystem_closes_the_channel(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey, shared_wg
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-s",
            "no-such-subsystem",
            password="123",
        )

        ssh_client.communicate(timeout=timeout)
        assert ssh_client.returncode != 0

    # https://github.com/warp-tech/warpgate/issues/2777
    def test_window_change_while_connecting_reaches_the_target(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # Some clients (e.g. Tabby) request the PTY at a default size and send
        # their real size right after the shell request, while Warpgate is
        # still connecting to the target. That resize must not be lost.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.settimeout(timeout)
            channel.get_pty(width=80, height=24)
            channel.invoke_shell()
            channel.resize_pty(width=235, height=54)
            channel.sendall(b"stty size; exit\n")

            output = b""
            while b"54 235" not in output:
                try:
                    chunk = channel.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                output += chunk
            assert b"54 235" in output, output
        finally:
            transport.close()

    def test_unknown_host_key_prompts_before_the_target_is_reached(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        # The trust prompt is shown on the client's own PTY channel, and the
        # host key is checked while the target connection is being dialed — so
        # the channel has to be open and carrying a PTY by then, before
        # anything of the target's exists. A session that only confirms its
        # channels once the target is up has nowhere to ask, and #1286 is back:
        # the connection is dropped instead of prompting.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            api.update_parameters(
                sdk.ParameterUpdate(
                    ssh_host_key_verification=sdk.SshHostKeyVerificationMode.PROMPT
                )
            )
        try:
            ssh_client = processes.start_ssh_client(
                # -tt: force a pty even though our stdin is a pipe, otherwise
                # there is no channel to prompt on.
                "-tt",
                f"{user.username}:{ssh_target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                "-o",
                "IdentityFile=ssh-keys/id_ed25519",
                "-o",
                "PreferredAuthentications=publickey",
                stderr=subprocess.STDOUT,
            )

            prompt = read_until(
                ssh_client.stdout, b"Trust this key?", time.monotonic() + timeout
            )
            assert b"Trust this key?" in prompt, prompt

            # The answer is matched as a single-byte console input, so nothing
            # else may ride along in the same packet.
            ssh_client.stdin.write(b"y")
            ssh_client.stdin.flush()
            time.sleep(1)

            # Typed before the target is necessarily up: early stdin is
            # buffered by the remote client and replayed into the shell.
            ssh_client.stdin.write(b"echo host-key-marker\nexit\n")
            ssh_client.stdin.flush()
            assert b"host-key-marker" in ssh_client.communicate(timeout=timeout)[0]
        finally:
            with admin_client(url) as api:
                api.update_parameters(
                    sdk.ParameterUpdate(
                        ssh_host_key_verification=sdk.SshHostKeyVerificationMode.AUTOACCEPT
                    )
                )

    def test_signals(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "sh",
            "-c",
            '"pkill -9 sh"',
            password="123",
        )

        ssh_client.communicate(timeout=timeout)
        assert ssh_client.returncode != 0

    # A ControlMaster closes a mux session on EOF without waiting for
    # exit-status (#2872); the plain client is the control.
    @pytest.mark.parametrize("multiplexed", [False, True])
    def test_exit_status_after_output_closes(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        multiplexed,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        destination = [
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
        ]
        command = "exec >&- 2>&-; sleep 1; exit 3"
        with tempfile.TemporaryDirectory() as tmp:
            if multiplexed:
                control_path = os.path.join(tmp, "mux")
                processes.start_ssh_client(
                    *destination,
                    "-o",
                    "ControlMaster=yes",
                    "-o",
                    f"ControlPath={control_path}",
                    "-N",
                    password="123",
                )
                for _ in range(timeout * 10):
                    if os.path.exists(control_path):
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError("the master never opened its control socket")
                ssh_client = processes.start_ssh_client(
                    *destination,
                    "-o",
                    "ControlMaster=no",
                    "-o",
                    f"ControlPath={control_path}",
                    command,
                    stderr=subprocess.PIPE,
                )
            else:
                ssh_client = processes.start_ssh_client(
                    *destination,
                    command,
                    password="123",
                    stderr=subprocess.PIPE,
                )

            stderr = ssh_client.communicate(timeout=timeout)[1]

        assert ssh_client.returncode == 3, stderr

    def test_direct_tcpip(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # The destination is served by this test rather than a public site: a
        # public HTTPS site answered with a redirect, which requests followed
        # over a direct connection, so the asserted response never crossed
        # the tunnel. The body spans several SSH packets and carries a per-run
        # nonce, so only a complete forward reproduces it. Plain HTTP is
        # enough — the byte stream is under test, not TLS.
        nonce = uuid4().hex
        body = nonce.encode() * 4096
        served = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                served.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        # All interfaces: the target container reaches the runner through the
        # Docker host gateway, not through loopback.
        server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        local_port = alloc_port()
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "-L",
            f"{local_port}:host.docker.internal:{server.server_address[1]}",
            "-N",
            password="123",
        )
        try:
            wait_port(local_port, recv=False)

            s = requests.Session()
            retries = requests.adapters.Retry(total=5, backoff_factor=1)
            s.mount("http://", requests.adapters.HTTPAdapter(max_retries=retries))
            response = s.get(
                f"http://localhost:{local_port}/{nonce}",
                timeout=timeout,
                allow_redirects=False,
            )
            assert response.status_code == 200
            assert response.content == body
            assert f"/{nonce}" in served
        finally:
            ssh_client.kill()
            server.shutdown()
            server.server_close()

    # https://github.com/warp-tech/warpgate/issues/2680
    def test_direct_tcpip_recording_ends_with_its_last_channel(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # Each forwarded host:port is recorded through a recorder that holds an
        # open file. Channels open at the same time share it, but once the last
        # of them closes it must be released: kept for the whole SSH session, a
        # client that keeps forwarding to new ports (VS Code) runs the process
        # out of file descriptors.
        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                while data := self.request.recv(4096):
                    self.request.sendall(data)

        servers = []
        for _ in range(3):
            # All interfaces: the target container reaches the runner through
            # the Docker host gateway, not through loopback.
            server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), Echo)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        shared_port, *other_ports = [s.server_address[1] for s in servers]

        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        def open_forward(port):
            channel = transport.open_channel(
                "direct-tcpip",
                ("host.docker.internal", port),
                ("127.0.0.1", 0),
                timeout=timeout,
            )
            channel.settimeout(timeout)
            channel.sendall(b"ping")
            echoed = b""
            while len(echoed) < 4:
                chunk = channel.recv(4 - len(echoed))
                assert chunk, f"forward to {port} closed before echoing"
                echoed += chunk
            assert echoed == b"ping"
            return channel

        def recordings_by_port(api):
            [session] = api.get_sessions(username=user.username).items
            by_port = {}
            for recording in api.get_session_recordings(session.id):
                if recording.kind != sdk.RecordingKind.TRAFFIC:
                    continue
                port = json.loads(recording.metadata)["port"]
                by_port.setdefault(port, []).append(recording)
            return by_port

        def wait_for_recordings(api, condition, what):
            deadline = time.monotonic() + timeout
            while True:
                by_port = recordings_by_port(api)
                if condition(by_port):
                    return by_port
                if time.monotonic() > deadline:
                    raise AssertionError(f"{what}: {by_port}")
                time.sleep(0.5)

        def ended(by_port, port):
            return [r.ended is not None for r in by_port.get(port, [])] == [True]

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            first = open_forward(shared_port)
            second = open_forward(shared_port)
            for port in other_ports:
                open_forward(port).close()
            first.close()

            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                by_port = wait_for_recordings(
                    api,
                    lambda by_port: all(ended(by_port, p) for p in other_ports),
                    "recordings of closed forwards did not end",
                )
                [shared] = by_port[shared_port]
                assert shared.ended is None, "recording ended while a channel still uses it"

                second.close()
                wait_for_recordings(
                    api,
                    lambda by_port: ended(by_port, shared_port),
                    "recording did not end with its last channel",
                )
        finally:
            transport.close()
            for server in servers:
                server.shutdown()
                server.server_close()

    # https://github.com/warp-tech/warpgate/issues/2328
    def test_direct_tcpip_server_speaks_first(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # The first direct-tcpip channel to a given host:port must deliver bytes
        # the target sends on its own, before the client writes anything (#2328).
        # The target's own sshd (localhost:22 inside the container) greets with an
        # SSH-2.0 banner immediately, so it is a convenient server-first peer.
        #
        # On the buggy code the channel-open confirmation races the target's first
        # bytes and can lose, so the client never sees the banner. The race is
        # timing-sensitive: a single connection is flaky, but the first channel to
        # a host:port in a *fresh* session reliably loses often enough that a
        # handful of fresh sessions makes the regression deterministic. Recording
        # is left at its default (on) — that is the exact scenario reported.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        checked = 0
        spawns = 0
        while checked < 8:
            # An ssh client that dies before the listener is up never opened a
            # channel, so it can't count as a pass — respawn it, within a
            # budget that still fails on systemic death.
            spawns += 1
            assert spawns <= 12, "too many ssh client startup failures"

            local_port = alloc_port()
            ssh_client = processes.start_ssh_client(
                f"{user.username}:{ssh_target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                *common_args,
                "-L",
                f"{local_port}:localhost:22",
                "-N",
                password="123",
            )
            try:
                # Do not probe the port first: every accepted connection opens a
                # fresh channel. A refused connection (listener not up yet) opens
                # nothing, so retrying the connect is safe — the first one that
                # succeeds is channel #1.
                deadline = time.time() + timeout
                conn = None
                while time.time() < deadline and ssh_client.poll() is None:
                    try:
                        conn = socket.create_connection(
                            ("localhost", local_port), timeout=5
                        )
                        break
                    except socket.error:
                        time.sleep(0.1)
                if conn is None:
                    assert ssh_client.poll() is not None, (
                        f"check {checked}: forwarded port never came up"
                    )
                    continue

                conn.settimeout(8)
                try:
                    banner = conn.recv(100)
                except socket.timeout:
                    banner = b""
                finally:
                    conn.close()

                assert banner.startswith(b"SSH-2.0"), (
                    f"check {checked}: first-channel banner never arrived "
                    f"(got {banner!r}) — server-first bytes were dropped"
                )
                checked += 1
            finally:
                ssh_client.kill()

    # https://github.com/warp-tech/warpgate/issues/2658
    def test_direct_tcpip_payload_starting_with_ctrl_c(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # A terminal sends Ctrl-C as 0x03, and a session that is still
        # connecting to its target is aborted when one arrives. Forwarded data
        # is not keystrokes: RDP opens with a 0x03 TPKT header, and under `-N`
        # the first forwarded connection is what starts the target connection,
        # so its first bytes land mid-connect and must not end the session.
        payload = b"\x03\x00\x00\x13" + uuid4().hex.encode()

        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                while data := self.request.recv(4096):
                    self.request.sendall(data)

        # All interfaces: the target container reaches the runner through the
        # Docker host gateway, not through loopback.
        server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), Echo)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()

        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        local_port = alloc_port()
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-L",
            f"{local_port}:host.docker.internal:{server.server_address[1]}",
            "-N",
            password="123",
        )
        try:
            # Do not probe the port first: the payload has to ride the
            # session's first forwarded connection, the one that starts the
            # target connection. A refused connection (listener not up yet)
            # opens no channel, so retrying the connect is safe.
            deadline = time.time() + timeout
            conn = None
            while time.time() < deadline and ssh_client.poll() is None:
                try:
                    conn = socket.create_connection(
                        ("localhost", local_port), timeout=5
                    )
                    break
                except socket.error:
                    time.sleep(0.1)
            assert conn is not None, "forwarded port never came up"

            with conn:
                conn.settimeout(timeout)
                conn.sendall(payload)
                echoed = b""
                while len(echoed) < len(payload):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    echoed += chunk

            assert echoed == payload, "forwarded data did not make the round trip"
            assert ssh_client.poll() is None, "the session was aborted"
        finally:
            ssh_client.kill()
            server.shutdown()
            server.server_close()

    # https://github.com/warp-tech/warpgate/issues/2494
    def test_output_survives_a_stalled_client_window(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # A client that stops draining a channel shuts its receive window, so
        # Warpgate's writes towards it queue up. If the session event loop parks
        # on one of those writes it can no longer answer the russh handler — and
        # the russh reader, blocked inside that handler, is the only thing that
        # can process the window update that would release the write. What parks
        # the reader is client->server traffic while the window is shut, so the
        # test sends some before draining.
        #
        # paramiko only replenishes the window from recv(), which gives the
        # precise control over draining that OpenSSH does not.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.settimeout(timeout)
            # More than everything in the path can hold: the client window, the
            # window Warpgate advertises to the target, and Warpgate's queues.
            channel.exec_command("head -c 67108864 /dev/zero")

            time.sleep(3)
            for _ in range(10):
                channel.sendall(b"x" * 4096)
                time.sleep(0.2)

            # Past the 2 MB paramiko had already buffered, so this can only be
            # satisfied by a session that is still moving data.
            wanted = 4 * 1024 * 1024
            received = 0
            while received < wanted:
                try:
                    chunk = channel.recv(65536)
                except socket.timeout:
                    raise AssertionError(
                        f"transfer stalled after {received} of {wanted} bytes"
                    )
                assert chunk, f"channel closed after {received} of {wanted} bytes"
                received += len(chunk)
        finally:
            transport.close()

    # https://github.com/warp-tech/warpgate/issues/2498
    def test_direct_tcpip_stuck_open_does_not_block_siblings(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # A direct-tcpip destination that never answers leaves the target's
        # sshd blocked in connect() with no timeout, so warpgate never gets a
        # CHANNEL_OPEN reply. That open used to be awaited on the per-session
        # command loop, freezing every other channel of the session (#2498).
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        blackhole_port = alloc_port()
        good_port = alloc_port()
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            # TEST-NET-1: routable-looking, answered by nobody
            "-L",
            f"{blackhole_port}:192.0.2.1:80",
            "-L",
            f"{good_port}:localhost:22",
            "-N",
            password="123",
        )
        try:
            deadline = time.time() + timeout
            stuck = None
            while time.time() < deadline and ssh_client.poll() is None:
                try:
                    stuck = socket.create_connection(
                        ("localhost", blackhole_port), timeout=5
                    )
                    break
                except socket.error:
                    time.sleep(0.1)
            assert stuck is not None, "forwarded port never came up"

            # Confirm 192.0.2.1 really is a black hole here: if the network
            # answers with an RST or an ICMP unreachable, the open resolves and
            # there is nothing to be blocked by.
            stuck.settimeout(5)
            try:
                if stuck.recv(1) == b"":
                    pytest.skip("192.0.2.1 is not a black hole on this network")
            except socket.timeout:
                pass

            # The stuck open is now in flight. A sibling channel to a
            # known-good destination must still open and deliver bytes.
            sibling = socket.create_connection(("localhost", good_port), timeout=10)
            try:
                sibling.settimeout(10)
                banner = sibling.recv(100)
            finally:
                sibling.close()
            stuck.close()

            assert banner.startswith(b"SSH-2.0"), (
                f"sibling channel got {banner!r} — a stuck direct-tcpip open "
                f"is blocking the rest of the session"
            )
        finally:
            ssh_client.kill()

    def test_failed_connection_setup_closes_the_session(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        # An exec session has no terminal to print the error on. The client
        # only sees the connection close
        user, ssh_target = setup_user_and_target(
            processes,
            shared_wg,
            wg_c_ed25519_pubkey,
            ssh_port=1,
            jump_host=str(uuid4()),
        )
        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            try:
                channel.exec_command("true")
            except (paramiko.SSHException, EOFError):
                pass
            transport.join(10)
            assert not transport.is_active(), (
                "the session outlived a connection setup that failed"
            )
        finally:
            transport.close()

    @pytest.mark.parametrize("request_kind", ["direct-tcpip", "tcpip-forward"])
    def test_unanswered_forwarding_request_does_not_stall_the_session(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
        request_kind,
    ):
        # A target can take arbitrarily long to answer a direct-tcpip open or
        # a tcpip-forward. The session loop must still act on an admin close,
        # and the target client must still drop the target connection
        target = UnansweringForwardTarget()
        user, ssh_target = setup_user_and_target(
            processes,
            shared_wg,
            wg_c_ed25519_pubkey,
            ssh_port=target.port,
            host="127.0.0.1",
        )

        def request_forward():
            # Blocks until the connection closes
            try:
                if request_kind == "direct-tcpip":
                    transport.open_channel(
                        "direct-tcpip", ("192.0.2.1", 80), ("127.0.0.1", 1234)
                    )
                else:
                    transport.request_port_forward("127.0.0.1", 0)
            except (paramiko.SSHException, EOFError):
                pass

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.get_pty()
            # Warpgate connects to the target on the shell request
            channel.invoke_shell()
            assert target.shell_requested.wait(timeout), "target was never reached"

            threading.Thread(target=request_forward, daemon=True).start()
            assert target.forward_requested.wait(timeout), (
                "the forwarding request never reached the target"
            )

            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                (session,) = api.get_sessions(username=user.username).items
                api.close_session(session.id)

            transport.join(10)
            assert not transport.is_active(), (
                "the session did not act on the close while a forwarding "
                "request was waiting for the target"
            )
            assert target.abandoned.wait(10), (
                "the target connection outlived the session: its client is "
                "still waiting for the forwarding request to be answered"
            )
        finally:
            target.close()
            transport.close()

    def test_agent_forwarding_parallel(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # Parallel access to the forwarded agent used to deadlock the
        # session event loop (#1459)
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        agent_dir = tempfile.mkdtemp()
        agent_sock = f"{agent_dir}/agent.sock"
        processes.start(["ssh-agent", "-D", "-a", agent_sock])
        for _ in range(100):
            if os.path.exists(agent_sock):
                break
            time.sleep(0.1)

        key_path = f"{agent_dir}/key"
        subprocess.check_call(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", key_path])
        env = {**os.environ, "SSH_AUTH_SOCK": agent_sock}
        subprocess.check_call(["ssh-add", key_path], env=env)

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "-A",
            "ssh-add -L & ssh-add -L & ssh-add -L & wait",
            password="123",
            env=env,
        )
        output = ssh_client.communicate(timeout=timeout)[0]
        assert ssh_client.returncode == 0
        assert output.count(b"ssh-ed25519") == 3

    def test_tcpip_forward(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        fw_port = alloc_port()
        pf_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "-R",
            f"{fw_port}:www.google.com:443",
            "-N",
            password="123",
        )
        # time.sleep(5)
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "curl",
            "-vk",
            "--http1.1",
            "-H", "Host: www.google.com",
            f"https://localhost:{fw_port}",
            password="123",
        )
        output = ssh_client.communicate(timeout=timeout)[0]
        assert ssh_client.returncode == 0
        assert b"</html>" in output
        pf_client.kill()

    def test_shell(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        script = dedent(
            f"""
            set timeout {timeout - 5}

            spawn ssh -tt {user.username}:{ssh_target.name}@localhost -p {shared_wg.ssh_port} -o StrictHostKeychecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password

            expect "password:"
            sleep 0.5
            send "123\\r"

            expect "#"
            sleep 0.5
            send "ls /bin/sh\\r"
            send "exit\\r"

            expect {{
                "/bin/sh"  {{ exit 0; }}
                eof {{ exit 1; }}
            }}

            exit 1
            """
        )

        ssh_client = processes.start(
            ["expect", "-d"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )

        output = ssh_client.communicate(script.encode(), timeout=timeout)[0]
        assert ssh_client.returncode == 0, output

    def test_connection_error(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        # Point the target at a port nothing listens on.
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            options = ssh_target.options.actual_instance
            options.port = alloc_port()
            api.update_target(
                ssh_target.id,
                sdk.TargetDataRequest(
                    name=ssh_target.name,
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(options),
                ),
            )

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            # Service messages only go to channels with a PTY.
            "-tt",
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            password="123",
        )

        shown = ssh_client.communicate(timeout=60)[0].decode(errors="replace")
        assert ssh_client.returncode != 0
        # The user is told what happened, not what the OS said.
        assert "Target connection failed: Target refused the connection" in shown, repr(
            shown[-400:]
        )
        assert "os error" not in shown, repr(shown[-400:])

    def test_sftp(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        with tempfile.TemporaryDirectory() as f:
            subprocess.check_call(
                [
                    "sftp",
                    "-P",
                    str(shared_wg.ssh_port),
                    "-o",
                    f"User={user.username}:{ssh_target.name}",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "IdentityFile=ssh-keys/id_ed25519",
                    "-o",
                    "PreferredAuthentications=publickey",
                    "-o",
                    "StrictHostKeychecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "localhost:/etc/passwd",
                    f,
                ],
                stdout=subprocess.PIPE,
            )

            assert "root:x:0:0:root" in open(f + "/passwd").read()

    def test_insecure_protos(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_rsa_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_rsa_pubkey,
            extra_config='''
            PubkeyAcceptedKeyTypes=ssh-rsa
            ''',
        )

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo", "123",
            password="123",
            stderr=subprocess.PIPE,
        )

        ssh_client.wait(timeout=timeout)
        assert ssh_client.returncode != 0

        # The request shape of a client that predates `crypto_level`
        ssh_target.options.actual_instance.crypto_level = None
        ssh_target.options.actual_instance.allow_insecure_algos = True
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            api.update_target(ssh_target.id, sdk.TargetDataRequest(
                name=ssh_target.name,
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=ssh_target.options,
            ))

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo", "123",
            password="123",
        )

        stdout, _ = ssh_client.communicate(timeout=timeout)
        assert b"123\n" == stdout

    def test_post_quantum_only_crypto_level(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        for kex, connects in [
            ("curve25519-sha256", False),
            ("sntrup761x25519-sha512@openssh.com", True),
        ]:
            user, ssh_target = setup_user_and_target(
                processes, shared_wg, wg_c_ed25519_pubkey,
                extra_config=f"KexAlgorithms {kex}",
            )

            def echo_through_warpgate():
                return echo_through(
                    processes, shared_wg, user, ssh_target, timeout
                )

            # Reachable at the default level, so a refusal below is the level's
            assert echo_through_warpgate(), kex

            ssh_target.options.actual_instance.crypto_level = (
                sdk.SshCryptoLevel.POSTQUANTUMONLY
            )
            with admin_client(url) as api:
                api.update_target(ssh_target.id, sdk.TargetDataRequest(
                    name=ssh_target.name,
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=ssh_target.options,
                ))

            assert echo_through_warpgate() == connects, kex

    @pytest.mark.parametrize(
        "kex",
        [
            # https://github.com/warp-tech/warpgate/issues/2955
            "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
        ],
    )
    def test_target_offering_only_fallback_kex(
        self,
        kex,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey,
            extra_config=f"KexAlgorithms {kex}",
        )

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo", "123",
            password="123",
        )

        stdout, _ = ssh_client.communicate(timeout=timeout)
        assert b"123\n" == stdout
