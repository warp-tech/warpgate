import subprocess
from uuid import uuid4

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess


class Test:
    def test_bad_target(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))

        ssh_client = processes.start_ssh_client(
            "-t",
            f"{user.username}:badtarget@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "echo",
            "hello",
            stderr=subprocess.PIPE,
            password="123",
        )
        stderr = ssh_client.communicate(timeout=timeout)[1]
        assert ssh_client.returncode == 255, stderr
        assert b"Permission denied" in stderr
