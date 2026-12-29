"""A target's inactivity override does not affect other SSH targets."""

import socket
import time
from uuid import uuid4

import paramiko
import pytest

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import setup_user_and_target
from .util import wait_port


@pytest.fixture
def inactivity_wg(processes: ProcessManager):
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(sdk.ParameterUpdate(ssh_inactivity_timeout_seconds=30))
    yield wg


def _check_shell_command(channel):
    marker = uuid4().hex
    # Split the marker so that terminal echo cannot count as command output.
    channel.settimeout(10)
    channel.sendall(f"printf '%s%s\\n' '{marker[:16]}' '{marker[16:]}'\n".encode())
    deadline = time.monotonic() + 10
    output = b""
    while True:
        remaining = deadline - time.monotonic()
        assert remaining > 0, f"Shell did not become quiet after command: {output!r}"
        # Drain the prompt and any trailing shell output before measuring idle time.
        channel.settimeout(min(0.2, remaining))
        try:
            chunk = channel.recv(4096)
        except socket.timeout:
            if marker.encode() in output:
                return
            continue
        assert chunk, f"Shell closed before command completed: {output!r}"
        output += chunk


def test_target_inactivity_timeout(
    processes: ProcessManager,
    inactivity_wg: WarpgateProcess,
    wg_c_ed25519_pubkey,
    shared_ssh_port,
):
    user_a, target_a = setup_user_and_target(
        processes, inactivity_wg, wg_c_ed25519_pubkey, ssh_port=shared_ssh_port
    )
    user_b, target_b = setup_user_and_target(
        processes, inactivity_wg, wg_c_ed25519_pubkey, ssh_port=shared_ssh_port
    )
    with admin_client(f"https://localhost:{inactivity_wg.http_port}") as api:
        options = target_a.options.actual_instance
        options.inactivity_timeout_seconds = 3
        api.update_target(
            target_a.id,
            sdk.TargetDataRequest(
                name=target_a.name,
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(options),
            ),
        )

    transports = []
    try:
        for user, target in ((user_a, target_a), (user_b, target_b)):
            transport = paramiko.Transport(
                socket.create_connection(("localhost", inactivity_wg.ssh_port), timeout=10)
            )
            transports.append(transport)
            transport.banner_timeout = 10
            transport.auth_timeout = 10
            transport.channel_timeout = 10
            transport.connect(username=f"{user.username}:{target.name}", password="123")
            channel = transport.open_session(timeout=10)
            channel.settimeout(10)
            channel.get_pty()
            channel.invoke_shell()
            _check_shell_command(channel)

            idle_started = time.monotonic()
            if target is target_a:
                transport.join(15)
                idle_elapsed = time.monotonic() - idle_started
                assert not transport.is_active(), "Target A ignored its 3s override"
                # Allow for draining the prompt and receiving the disconnect.
                assert 2.5 <= idle_elapsed <= 15, (
                    f"Target A disconnected after {idle_elapsed:.2f}s of inactivity"
                )
            else:
                # No keepalive or input while the target uses the global 30s limit.
                while (remaining := idle_started + 15 - time.monotonic()) > 0:
                    time.sleep(remaining)
                assert transport.is_active(), "Target B disconnected during 15s idle"
                assert not channel.closed, "Target B's shell closed during 15s idle"
                _check_shell_command(channel)
    finally:
        for transport in transports:
            transport.close()
