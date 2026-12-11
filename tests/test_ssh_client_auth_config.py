"""
Tests for SSH client authentication method configuration via Parameters API.

These tests verify that SSH auth methods can be configured via the Parameters API
and that the configuration actually affects SSH authentication behavior.
"""
from pathlib import Path
import subprocess

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import common_args, setup_user_and_target
from .util import wait_port

publickey_args = [
    "-o",
    "IdentityFile=ssh-keys/id_ed25519",
    "-o",
    "PreferredAuthentications=publickey",
]


class TestSSHClientAuthConfigAPI:
    """Test SSH client authentication method configuration via API."""

    def test_get_ssh_auth_parameters(
        self,
        shared_wg: WarpgateProcess,
    ):
        """Test that SSH auth parameters are returned by the API."""
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            params = api.get_parameters()
            assert params.ssh_client_auth_publickey is True
            assert params.ssh_client_auth_password is True
            assert params.ssh_client_auth_keyboard_interactive is True


class TestSSHClientAuthConfigE2E:
    """E2E tests verifying SSH auth methods are actually enforced."""

    def _start_wg(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        *,
        publickey: bool,
        password: bool,
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(wg.ssh_port, for_process=wg.process)
        user, ssh_target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        with admin_client(f"https://localhost:{wg.http_port}") as api:
            api.update_parameters(
                sdk.ParameterUpdate(
                    ssh_client_auth_publickey=publickey,
                    ssh_client_auth_password=password,
                    ssh_client_auth_keyboard_interactive=False,
                )
            )
        return wg, f"{user.username}:{ssh_target.name}@localhost"

    def _ssh(self, processes: ProcessManager, wg, login, timeout, *args, **kwargs):
        ssh_client = processes.start_ssh_client(
            login,
            "-p",
            str(wg.ssh_port),
            *args,
            "ls",
            "/bin/sh",
            stderr=subprocess.PIPE,
            **kwargs,
        )
        stdout, stderr = ssh_client.communicate(timeout=timeout)
        return ssh_client.returncode, stdout, stderr

    def test_publickey_only(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
    ):
        wg, login = self._start_wg(
            processes, wg_c_ed25519_pubkey, publickey=True, password=False
        )

        code, stdout, stderr = self._ssh(processes, wg, login, timeout, *publickey_args)
        assert (code, stdout) == (0, b"/bin/sh\n"), stderr

        code, _, stderr = self._ssh(
            processes, wg, login, timeout, *common_args, password="123"
        )
        assert code == 255, stderr
        assert b"Permission denied" in stderr

    def test_password_only(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
    ):
        wg, login = self._start_wg(
            processes, wg_c_ed25519_pubkey, publickey=False, password=True
        )

        code, stdout, stderr = self._ssh(
            processes, wg, login, timeout, *common_args, password="123"
        )
        assert (code, stdout) == (0, b"/bin/sh\n"), stderr

        code, _, stderr = self._ssh(processes, wg, login, timeout, *publickey_args)
        assert code == 255, stderr
        assert b"Permission denied" in stderr
