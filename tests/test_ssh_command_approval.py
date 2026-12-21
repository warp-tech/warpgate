"""Per-command administrator approval for SSH targets.

The client's exec is held before the target is dialed; an administrator
approves that exact command, and only that one command runs.
"""

import os
import time
from uuid import uuid4

import paramiko
import pytest

from .api_client import admin_client, sdk
from .approval_util import create_password_user
from .conftest import ProcessManager, WarpgateProcess
from .util import wait_port

common_args = [
    "-i",
    "/dev/null",
    "-o",
    "PreferredAuthentications=password",
]


def setup_command_target(processes, wg, warpgate_client_key, **target_kwargs):
    ssh_port = processes.start_ssh_server(
        trusted_keys=[warpgate_client_key.read_text()],
    )
    wait_port(ssh_port)
    url = f"https://localhost:{wg.http_port}"
    with admin_client(url) as api:
        user, role = create_password_user(api)
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"ssh-{uuid4()}",
                require_approval=False,
                require_command_approval=True,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host="localhost",
                        port=ssh_port,
                        username="root",
                        auth=sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                    )
                ),
                **target_kwargs,
            )
        )
        api.add_target_role(target.id, role.id)
    return user, target


def wait_for_pending_command(api, target_name, username, deadline=15):
    for _ in range(deadline * 4):
        for approval in api.get_command_approvals():
            if approval.target == target_name and approval.username == username:
                return approval
        time.sleep(0.25)
    raise AssertionError("command did not appear in the pending-approval list")


class Test:
    def test_approved_command_runs(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_command_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-o",
            "SendEnv=WARPGATE_TEST_FOO",
            "echo approved-marker",
            password="123",
            env={**os.environ, "WARPGATE_TEST_FOO": "bar"},
        )

        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            approval = wait_for_pending_command(api, target.name, user.username)
            assert approval.command == "echo approved-marker"
            # OpenSSH also sends locale variables (LANG/LC_*) unprompted;
            # those are fine, but nothing else may ride along, and the
            # explicitly sent variable must be there verbatim.
            environment = {env.name: env.value for env in approval.environment}
            assert environment.pop("WARPGATE_TEST_FOO") == "bar"
            assert all(
                name == "LANG" or name.startswith("LC_") for name in environment
            ), f"unexpected environment forwarded: {environment}"
            # Nothing has run yet: the client is still held.
            assert client.poll() is None
            api.approve_command(
                approval.id,
                sdk.ResolveCommandRequest(command=approval.command),
            )

        stdout, _ = client.communicate(timeout=timeout)
        assert stdout == b"approved-marker\n"
        assert client.returncode == 0

    def test_rejected_command_never_runs(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_command_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo rejected-marker",
            password="123",
        )

        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            approval = wait_for_pending_command(api, target.name, user.username)
            api.reject_command(
                approval.id,
                sdk.ResolveCommandRequest(command=approval.command),
            )

        stdout, _ = client.communicate(timeout=timeout)
        assert b"rejected-marker" not in stdout
        assert client.returncode != 0

    def test_shell_is_refused(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_command_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            password="123",
        )
        stdout, _ = client.communicate(b"echo shell-marker\n", timeout=timeout)
        assert b"shell-marker" not in stdout
        assert client.returncode != 0

    def test_port_forward_is_refused(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_command_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-N",
            "-o",
            "ExitOnForwardFailure=yes",
            "-L",
            "127.0.0.1:0:127.0.0.1:22",
            password="123",
        )
        client.communicate(timeout=timeout)
        assert client.returncode != 0

    def test_second_channel_is_refused_while_command_held(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, target = setup_command_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        transport.connect(
            username=f"{user.username}:{target.name}", password="123"
        )
        try:
            channel = transport.open_session(timeout=timeout)
            channel.exec_command("echo first-marker")

            url = f"https://localhost:{shared_wg.http_port}"
            with admin_client(url) as api:
                approval = wait_for_pending_command(api, target.name, user.username)
                # A second channel would be a second command: refused even
                # before the first is decided.
                with pytest.raises(paramiko.ChannelException):
                    transport.open_session(timeout=timeout)
                api.approve_command(
                    approval.id,
                    sdk.ResolveCommandRequest(command=approval.command),
                )

            assert channel.recv(1024) == b"first-marker\n"
            assert channel.recv_exit_status() == 0
        finally:
            transport.close()

    def test_conflicting_approval_modes_are_rejected(
        self,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            with pytest.raises(Exception):
                api.create_target(
                    sdk.TargetDataRequest(
                        name=f"ssh-{uuid4()}",
                        require_approval=True,
                        require_command_approval=True,
                        ticket_requests_disabled=False,
                        ticket_require_approval=False,
                        options=sdk.TargetOptions(
                            sdk.TargetOptionsTargetSSHOptions(
                                kind="Ssh",
                                allow_insecure_algos=False,
                                host="localhost",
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

    def test_command_approval_on_non_ssh_target_is_rejected(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            with pytest.raises(Exception):
                api.create_target(
                    sdk.TargetDataRequest(
                        name=f"http-{uuid4()}",
                        require_approval=False,
                        require_command_approval=True,
                        ticket_requests_disabled=False,
                        ticket_require_approval=False,
                        options=sdk.TargetOptions(
                            sdk.TargetOptionsTargetHTTPOptions(
                                kind="Http",
                                headers={},
                                url=f"http://localhost:{echo_server_port}",
                                tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
                            )
                        ),
                    )
                )
