import json
import os
import socket
import socketserver
import struct
import subprocess
import threading
from urllib.parse import quote
from uuid import uuid4

import paramiko
import pytest

from .api_client import admin_client, sdk
from .approval_util import (
    assert_no_pending_approval,
    assert_request_disappears,
    create_password_user,
    psql_held,
    wait_for_pending_approval,
    wait_for_recording,
)
from .conftest import ProcessManager, WarpgateProcess
from .util import alloc_port, poll, wait_port

# The clients request this address. Warpgate must connect to the target anyway
BOGUS_DESTINATION = ("192.0.2.1", 9)


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


@pytest.fixture(scope="module")
def echo_port():
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    server = socketserver.ThreadingTCPServer(("127.0.0.1", alloc_port()), _EchoHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def _create_tcp_target(api, role, port, require_approval=False):
    target = api.create_target(
        sdk.TargetDataRequest(
            name=f"tcp-{uuid4()}",
            require_approval=require_approval,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetTcpOptions(
                    kind="Tcp", host="127.0.0.1", port=port
                )
            ),
        )
    )
    api.add_target_role(target.id, role.id)
    return target


def _setup(wg: WarpgateProcess, port, require_approval=False):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user, role = create_password_user(api)
        target = _create_tcp_target(api, role, port, require_approval)
    return user, target


def _recv_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError(f"connection closed after {data!r}")
        data += chunk
    return data


def _socks_send_login(wg: WarpgateProcess, username, password, timeout):
    wait_port(wg.socks_port, recv=False)
    sock = socket.create_connection(("127.0.0.1", wg.socks_port), timeout=timeout)
    sock.sendall(b"\x05\x01\x02")
    assert _recv_exact(sock, 2) == b"\x05\x02"
    username, password = username.encode(), password.encode()
    sock.sendall(
        b"\x01" + bytes([len(username)]) + username + bytes([len(password)]) + password
    )
    return sock


def _socks_login(wg: WarpgateProcess, username, password, timeout):
    """Returns the socket and the status byte of the login reply"""
    sock = _socks_send_login(wg, username, password, timeout)
    version, status = _recv_exact(sock, 2)
    assert version == 1
    return sock, status


def _socks_connect(sock):
    """Sends CONNECT and returns the reply code"""
    host, port = BOGUS_DESTINATION
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port))
    reply = _recv_exact(sock, 10)
    return reply[1]


def _echoes(sock):
    sock.sendall(b"hello")
    return _recv_exact(sock, 5) == b"hello"


TRANSFER_SIZE = 4 * 1024 * 1024


def _echoes_a_large_transfer(send, recv, close_write, timeout):
    """Half-closes after sending. The echo that is still on its way must arrive"""
    payload = os.urandom(TRANSFER_SIZE)
    received = bytearray()

    def read():
        while chunk := recv(65536):
            received.extend(chunk)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    send(payload)
    close_write()
    reader.join(timeout)
    return not reader.is_alive() and bytes(received) == payload


def _closed_by_server(sock):
    try:
        while sock.recv(1024):
            pass
    except ConnectionResetError:
        pass
    except socket.timeout:
        return False
    return True


def _closed_event(api, target):
    def find():
        for entry in api.get_logs(sdk.GetLogsRequest(limit=500)):
            values = entry.values or {}
            if (
                values.get("_type") == "SocksConnectionClosed1"
                and values.get("target_name") == target.name
            ):
                return values

    return poll(find)


def _ssh_login(wg: WarpgateProcess, user, target, password="123"):
    wait_port(wg.ssh_port)
    transport = paramiko.Transport(("localhost", wg.ssh_port))
    transport.connect(username=f"{user.username}:{target.name}", password=password)
    return transport


def _ssh_forward(transport, timeout):
    channel = transport.open_channel(
        "direct-tcpip", BOGUS_DESTINATION, ("127.0.0.1", 1), timeout=timeout
    )
    channel.settimeout(timeout)
    return channel


def _ssh_shell(transport, timeout):
    shell = transport.open_session(timeout=timeout)
    shell.settimeout(timeout)
    shell.get_pty()
    shell.invoke_shell()
    return shell


def _shell_shows(shell, text, times=1, output=b""):
    while output.count(text) < times:
        chunk = shell.recv(1024)
        assert chunk, f"the shell closed before showing {text!r}"
        output += chunk
    return output


def _in_thread(fn):
    """Returns the thread and a dict that gets the `value` or the `error`"""
    result = {}

    def run():
        try:
            result["value"] = fn()
        except Exception as error:
            result["error"] = error

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, result


class Test:
    def test_socks(self, timeout, shared_wg: WarpgateProcess, echo_port):
        user, target = _setup(shared_wg, echo_port)

        sock, status = _socks_login(
            shared_wg, f"{user.username}:{target.name}", "123", timeout
        )
        assert status == 0
        assert _socks_connect(sock) == 0
        assert _echoes(sock)
        sock.close()

        url = f"https://localhost:{shared_wg.http_port}"
        recording = wait_for_recording(url, user.username, sdk.RecordingKind.TRAFFIC)
        assert json.loads(recording.metadata) == {
            "type": "socks-connect",
            "host": "127.0.0.1",
            "port": echo_port,
        }

    def test_socks_with_curl(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        echo_server_port,
    ):
        user, target = _setup(shared_wg, echo_server_port)
        wait_port(shared_wg.socks_port, recv=False)

        # The proxy URL that the connection instructions show
        username = quote(f"{user.username}:{target.name}", safe="")
        host, port = BOGUS_DESTINATION
        curl = processes.start(
            [
                "curl",
                "--silent",
                "--show-error",
                "--max-time",
                str(timeout),
                "--proxy",
                f"socks5://{username}:123@127.0.0.1:{shared_wg.socks_port}",
                f"http://{host}:{port}/through-socks",
            ],
            stdout=subprocess.PIPE,
        )
        output = curl.communicate(timeout=timeout)[0]
        assert curl.returncode == 0
        assert json.loads(output)["path"] == "/through-socks"

    def test_socks_refusals_look_the_same(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            other_user, _ = create_password_user(api)

        statuses = set()
        for username, password in [
            (f"{user.username}:{target.name}", "wrong"),
            (f"{user.username}:no-such-target", "123"),
            (f"{other_user.username}:{target.name}", "123"),
            (f"no-such-user:{target.name}", "123"),
            (user.username, "123"),
        ]:
            sock, status = _socks_login(shared_wg, username, password, timeout)
            statuses.add(status)
            # Nothing follows the refusal
            assert sock.recv(1) == b"", username
            sock.close()
        assert len(statuses) == 1 and 0 not in statuses, statuses

    def test_socks_refuses_a_target_of_another_kind(
        self, timeout, shared_wg: WarpgateProcess
    ):
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            user, role = create_password_user(api)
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
                            host="127.0.0.1",
                            port=22,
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
            api.add_target_role(ssh_target.id, role.id)

            secret = api.create_ticket(
                sdk.CreateTicketRequest(
                    target_name=ssh_target.name, username=user.username
                )
            ).secret

        for username in [f"{user.username}:{ssh_target.name}", f"ticket-{secret}"]:
            sock, status = _socks_login(shared_wg, username, "123", timeout)
            assert status != 0, username
            sock.close()

    def test_postgres_refuses_a_tcp_target(
        self, processes: ProcessManager, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)

        client = psql_held(processes, shared_wg.postgres_port, user, target)
        client.communicate(timeout=timeout)
        assert client.returncode != 0

        # Refused before an administrator is asked
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            assert_no_pending_approval(api, target.name, user.username)

    def test_socks_needs_a_password_login(self, timeout, shared_wg: WarpgateProcess):
        wait_port(shared_wg.socks_port, recv=False)
        sock = socket.create_connection(
            ("127.0.0.1", shared_wg.socks_port), timeout=timeout
        )
        # The client offers "no authentication" only
        sock.sendall(b"\x05\x01\x00")
        assert _recv_exact(sock, 2) == b"\x05\xff"
        assert _closed_by_server(sock)
        sock.close()

    def test_socks_drops_a_client_that_is_not_socks(
        self, timeout, shared_wg: WarpgateProcess
    ):
        wait_port(shared_wg.socks_port, recv=False)
        sock = socket.create_connection(
            ("127.0.0.1", shared_wg.socks_port), timeout=timeout
        )
        sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert _closed_by_server(sock)
        sock.close()

    def test_socks_drops_a_login_that_sends_no_request(
        self, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        sock, status = _socks_login(
            shared_wg, f"{user.username}:{target.name}", "123", 30
        )
        assert status == 0
        assert _closed_by_server(sock)
        sock.close()

    def test_socks_large_transfer_and_half_close(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        sock, status = _socks_login(
            shared_wg, f"{user.username}:{target.name}", "123", timeout
        )
        assert status == 0
        assert _socks_connect(sock) == 0
        assert _echoes_a_large_transfer(
            sock.sendall, sock.recv, lambda: sock.shutdown(socket.SHUT_WR), timeout
        )
        sock.close()

        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            event = _closed_event(api, target)
        assert event["reason"] == "closed"
        size = str(TRANSFER_SIZE)
        assert (event["bytes_sent"], event["bytes_received"]) == (size, size)

    def test_socks_ticket(self, timeout, shared_wg: WarpgateProcess, echo_port):
        user, target = _setup(shared_wg, echo_port)
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            secret = api.create_ticket(
                sdk.CreateTicketRequest(target_name=target.name, username=user.username)
            ).secret

        sock, status = _socks_login(shared_wg, f"ticket-{secret}", "x", timeout)
        assert status == 0
        assert _socks_connect(sock) == 0
        assert _echoes(sock)
        sock.close()

    def test_socks_unreachable_target(self, timeout, shared_wg: WarpgateProcess):
        user, target = _setup(shared_wg, alloc_port())

        sock, status = _socks_login(
            shared_wg, f"{user.username}:{target.name}", "123", timeout
        )
        assert status == 0
        # Connection refused
        assert _socks_connect(sock) == 5
        sock.close()

    def test_socks_only_connects(self, timeout, shared_wg: WarpgateProcess, echo_port):
        user, target = _setup(shared_wg, echo_port)

        sock, status = _socks_login(
            shared_wg, f"{user.username}:{target.name}", "123", timeout
        )
        assert status == 0
        # BIND
        sock.sendall(b"\x05\x02\x00\x01" + bytes(6))
        # Command not supported
        assert _recv_exact(sock, 10)[1] == 7
        sock.close()

    def test_admin_closes_a_socks_session(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        sock, status = _socks_login(
            shared_wg, f"{user.username}:{target.name}", "123", timeout
        )
        assert status == 0
        assert _socks_connect(sock) == 0
        assert _echoes(sock)

        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            (session,) = [
                s for s in api.get_sessions().items if s.username == user.username
            ]
            assert session.protocol == "SOCKS"
            api.close_session(session.id)

            assert sock.recv(1) == b""
            sock.close()

            # The bytes are counted for a connection that did not end by itself
            event = _closed_event(api, target)
            assert event["reason"] == "aborted"
            assert (event["bytes_sent"], event["bytes_received"]) == ("5", "5")

    def test_socks_login_waits_for_admin_approval(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)
        url = f"https://localhost:{shared_wg.http_port}"

        result = {}

        def login():
            result["login"] = _socks_login(
                shared_wg, f"{user.username}:{target.name}", "123", 60
            )

        client = threading.Thread(target=login, daemon=True)
        client.start()

        with admin_client(url) as api:
            approval = wait_for_pending_approval(api, target.name, user.username)
            assert approval.protocol == "SOCKS"
            # The login has no answer while the request is pending
            assert client.is_alive()
            api.approve_session(
                approval.id,
                sdk.ApproveSessionRequest(
                    scope=sdk.ApprovalScope.ONCE, target=approval.target
                ),
            )

        client.join(timeout)
        sock, status = result["login"]
        assert status == 0
        assert _socks_connect(sock) == 0
        assert _echoes(sock)
        sock.close()

    def test_socks_login_rejected_by_an_administrator(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)

        client, result = _in_thread(
            lambda: _socks_login(shared_wg, f"{user.username}:{target.name}", "123", 60)
        )
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            approval = wait_for_pending_approval(api, target.name, user.username)
            api.reject_session(
                approval.id, sdk.RejectSessionRequest(target=approval.target)
            )

        client.join(timeout)
        sock, status = result["value"]
        assert status != 0
        assert _closed_by_server(sock)
        sock.close()

    def test_socks_client_leaving_clears_the_pending_approval(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)
        url = f"https://localhost:{shared_wg.http_port}"

        sock = _socks_send_login(
            shared_wg, f"{user.username}:{target.name}", "123", timeout
        )
        with admin_client(url) as api:
            wait_for_pending_approval(api, target.name, user.username)
        sock.close()
        assert_request_disappears(url, user, target)

    def test_ssh_port_forward(self, timeout, shared_wg: WarpgateProcess, echo_port):
        user, target = _setup(shared_wg, echo_port)
        wait_port(shared_wg.ssh_port)

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(username=f"{user.username}:{target.name}", password="123")

            channel = transport.open_channel(
                "direct-tcpip", BOGUS_DESTINATION, ("127.0.0.1", 1), timeout=timeout
            )
            channel.settimeout(timeout)
            assert _echoes(channel)
            channel.close()

            # A shell has nothing to run and stays open for the forwards
            shell = transport.open_session(timeout=timeout)
            shell.settimeout(timeout)
            shell.get_pty()
            shell.invoke_shell()
            _shell_shows(shell, b"Listening for local port forwards")
            assert not shell.closed

            # A command cannot run
            command = transport.open_session(timeout=timeout)
            command.settimeout(timeout)
            command.exec_command("true")
            assert command.recv_exit_status() == 1
            assert b"cannot run commands" in command.recv_stderr(1024)
        finally:
            transport.close()

        url = f"https://localhost:{shared_wg.http_port}"
        recording = wait_for_recording(url, user.username, sdk.RecordingKind.TRAFFIC)
        # The target, not the address that the client asked for
        assert json.loads(recording.metadata) == {
            "type": "ssh-direct-tcpip",
            "host": "127.0.0.1",
            "port": echo_port,
        }

    def test_ssh_stdio_forward_with_openssh(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        echo_port,
    ):
        user, target = _setup(shared_wg, echo_port)
        wait_port(shared_wg.ssh_port)
        host, port = BOGUS_DESTINATION

        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "-W",
            f"{host}:{port}",
            password="123",
        )
        assert client.communicate(b"hello\n", timeout=timeout)[0] == b"hello\n"
        assert client.returncode == 0

    def test_ssh_ticket(self, timeout, shared_wg: WarpgateProcess, echo_port):
        user, target = _setup(shared_wg, echo_port)
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            secret = api.create_ticket(
                sdk.CreateTicketRequest(target_name=target.name, username=user.username)
            ).secret
        wait_port(shared_wg.ssh_port)

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(username=f"ticket-{secret}", password="x")
            channel = transport.open_channel(
                "direct-tcpip", BOGUS_DESTINATION, ("127.0.0.1", 1), timeout=timeout
            )
            channel.settimeout(timeout)
            assert _echoes(channel)
        finally:
            transport.close()

    def test_ssh_port_forward_waits_for_admin_approval(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)
        url = f"https://localhost:{shared_wg.http_port}"
        wait_port(shared_wg.ssh_port)

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(username=f"{user.username}:{target.name}", password="123")

            # Refused at once: the target is known from the login
            with pytest.raises(paramiko.SSHException):
                transport.request_port_forward("127.0.0.1", 18080)

            result = {}

            def forward():
                result["channel"] = transport.open_channel(
                    "direct-tcpip", BOGUS_DESTINATION, ("127.0.0.1", 1), timeout=60
                )

            client = threading.Thread(target=forward, daemon=True)
            client.start()

            with admin_client(url) as api:
                approval = wait_for_pending_approval(api, target.name, user.username)
                # The forward has no answer while the request is pending
                assert client.is_alive()
                api.approve_session(
                    approval.id,
                    sdk.ApproveSessionRequest(
                        scope=sdk.ApprovalScope.ONCE, target=approval.target
                    ),
                )

            client.join(timeout)
            channel = result["channel"]
            channel.settimeout(timeout)
            assert _echoes(channel)
        finally:
            transport.close()

    def test_ssh_shell_waits_for_admin_approval(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)
        url = f"https://localhost:{shared_wg.http_port}"

        transport = _ssh_login(shared_wg, user, target)
        try:
            shell = _ssh_shell(transport, timeout)
            with admin_client(url) as api:
                approval = wait_for_pending_approval(api, target.name, user.username)
                shell.settimeout(1)
                try:
                    output = shell.recv(1024)
                except socket.timeout:
                    output = b""
                assert b"Listening" not in output
                shell.settimeout(timeout)
                api.approve_session(
                    approval.id,
                    sdk.ApproveSessionRequest(
                        scope=sdk.ApprovalScope.ONCE, target=approval.target
                    ),
                )
            _shell_shows(shell, b"Listening for local port forwards", output=output)
        finally:
            transport.close()

    def test_ssh_remote_forward_is_refused(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)
        wait_port(shared_wg.ssh_port)

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(username=f"{user.username}:{target.name}", password="123")
            with pytest.raises(paramiko.SSHException):
                transport.request_port_forward("127.0.0.1", 0)
        finally:
            transport.close()

    def test_ssh_login_after_a_wrong_password(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        echo_port,
        tmp_path,
    ):
        user, target = _setup(shared_wg, echo_port)
        wait_port(shared_wg.ssh_port)
        host, port = BOGUS_DESTINATION

        # Answers the first prompt with a wrong password
        askpass = tmp_path / "askpass.sh"
        askpass.write_text(
            "#!/bin/sh\n"
            'if [ -e "$0.asked" ]; then echo 123; else touch "$0.asked"; echo wrong; fi\n'
        )
        askpass.chmod(0o700)

        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=2",
            "-W",
            f"{host}:{port}",
            env={
                **os.environ,
                "SSH_ASKPASS": str(askpass),
                "SSH_ASKPASS_REQUIRE": "force",
            },
        )
        assert client.communicate(b"hello\n", timeout=timeout)[0] == b"hello\n"
        assert client.returncode == 0
        assert (tmp_path / "askpass.sh.asked").exists()

    def test_ssh_large_transfer_and_half_close(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        transport = _ssh_login(shared_wg, user, target)
        try:
            channel = _ssh_forward(transport, timeout)
            assert _echoes_a_large_transfer(
                channel.sendall, channel.recv, channel.shutdown_write, timeout
            )
        finally:
            transport.close()

    def test_ssh_forwards_are_separate_connections(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        transport = _ssh_login(shared_wg, user, target)
        try:
            first = _ssh_forward(transport, timeout)
            second = _ssh_forward(transport, timeout)
            first.sendall(b"first")
            second.sendall(b"second")
            assert _recv_exact(second, 6) == b"second"
            assert _recv_exact(first, 5) == b"first"

            first.close()
            assert _echoes(second)
        finally:
            transport.close()

    def test_ssh_unreachable_target(self, timeout, shared_wg: WarpgateProcess):
        user, target = _setup(shared_wg, alloc_port())

        transport = _ssh_login(shared_wg, user, target)
        try:
            shell = _ssh_shell(transport, timeout)
            with pytest.raises(paramiko.ChannelException):
                _ssh_forward(transport, timeout)
            _shell_shows(shell, b"127.0.0.1:1 failed: Target refused the connection")
            # The session is still usable
            assert transport.is_active()
        finally:
            transport.close()

    def test_ssh_shell_reports_the_connections(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        transport = _ssh_login(shared_wg, user, target)
        try:
            shell = _ssh_shell(transport, timeout)
            channel = _ssh_forward(transport, timeout)
            output = _shell_shows(shell, b"127.0.0.1:1 forwarded")
            channel.close()
            output = _shell_shows(shell, b"127.0.0.1:1 closed after", output=output)
            # The close reaches the session from both sides
            _ssh_forward(transport, timeout)
            output = _shell_shows(shell, b"forwarded", times=2, output=output)
            assert output.count(b"closed after") == 1
        finally:
            transport.close()

    def test_admin_closes_an_ssh_session(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port)

        transport = _ssh_login(shared_wg, user, target)
        try:
            channel = _ssh_forward(transport, timeout)
            assert _echoes(channel)

            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                (session,) = [
                    s for s in api.get_sessions().items if s.username == user.username
                ]
                api.close_session(session.id)

            assert channel.recv(1) == b""
            assert poll(lambda: not transport.is_active())
        finally:
            transport.close()

    def test_ssh_port_forward_rejected_by_an_administrator(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)

        transport = _ssh_login(shared_wg, user, target)
        try:
            client, result = _in_thread(lambda: _ssh_forward(transport, 60))
            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                approval = wait_for_pending_approval(api, target.name, user.username)
                api.reject_session(
                    approval.id, sdk.RejectSessionRequest(target=approval.target)
                )

            client.join(timeout)
            assert not client.is_alive()
            assert "value" not in result, "the forward opened after a rejection"
        finally:
            transport.close()

    def test_ssh_client_leaving_clears_the_pending_approval(
        self, timeout, shared_wg: WarpgateProcess, echo_port
    ):
        user, target = _setup(shared_wg, echo_port, require_approval=True)
        url = f"https://localhost:{shared_wg.http_port}"

        transport = _ssh_login(shared_wg, user, target)
        try:
            _in_thread(lambda: _ssh_forward(transport, 60))
            with admin_client(url) as api:
                wait_for_pending_approval(api, target.name, user.username)
        finally:
            transport.close()
        assert_request_disappears(url, user, target)
