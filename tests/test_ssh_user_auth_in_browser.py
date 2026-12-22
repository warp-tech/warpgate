import aiohttp
import pytest
import requests
from pathlib import Path
from uuid import uuid4

from .api_client import admin_client, sdk
from .approval_util import default_params
from .conftest import ProcessManager, WarpgateProcess
from .test_api import _create_user_api_token
from .util import wait_port


def setup_user_and_target(url, ssh_port, *, include_pk):
    with admin_client(url) as api:
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"),
        )
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        if include_pk:
            api.create_public_key_credential(
                user.id,
                sdk.NewPublicKeyCredential(
                    label="Public Key",
                    openssh_public_key=open("ssh-keys/id_ed25519.pub").read().strip()
                ),
            )
        api.add_user_role(user.id, role.id)
        api.update_user(
            user.id,
            sdk.UserDataRequest(
                username=user.username,
                credential_policy=sdk.UserRequireCredentialsPolicy(
                    ssh=[[sdk.CredentialKind.WEBUSERAPPROVAL]] if not include_pk else [
                        [
                            sdk.CredentialKind.PUBLICKEY,
                            sdk.CredentialKind.WEBUSERAPPROVAL,
                        ],
                    ],
                ),
            ),
        )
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
                        host="localhost",
                        port=ssh_port,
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
    return user, ssh_target


async def log_in_through_the_browser(processes, wg, user, ssh_target, timeout, *, scope):
    """Runs `ls /bin/sh` over SSH and approves the login in a web session"""
    url = f"https://localhost:{wg.http_port}"
    async with aiohttp.ClientSession() as session:
        await session.post(
            f"{url}/@warpgate/api/auth/login",
            json={
                "username": user.username,
                "password": "123",
            },
            headers={"Host": f"localhost:{wg.http_port}"},
            ssl=False,
        )
        ws = await session.ws_connect(url.replace('https:', 'wss:') + '/@warpgate/api/auth/web-auth-requests/stream', ssl=False)

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(wg.ssh_port),
            "-o",
            "IdentityFile=ssh-keys/id_ed25519",
            "ls",
            "/bin/sh",
        )

        msg = await ws.receive(5)

        auth_id = msg.data
        auth_state = await (await session.get(f'{url}/@warpgate/api/auth/state/{auth_id}', ssl=False)).json()
        assert auth_state['protocol'] == 'SSH'
        assert auth_state['state'] == 'WebUserApprovalNeeded'

        # An API token is not a browser session and can't stand in for one
        token = _create_user_api_token(url, user.username, "123")
        r = requests.post(
            f'{url}/@warpgate/api/auth/state/{auth_id}/approve',
            json={"scope": scope},
            headers={"X-Warpgate-Token": token},
            verify=False,
        )
        assert r.status_code == 401
        auth_state = await (await session.get(f'{url}/@warpgate/api/auth/state/{auth_id}', ssl=False)).json()
        assert auth_state['state'] == 'WebUserApprovalNeeded'

        r = await session.post(f'{url}/@warpgate/api/auth/state/{auth_id}/approve', json={"scope": scope}, ssl=False)
        assert r.status == 200

        ssh_client.stdin.write(b"\r\n")

        assert ssh_client.communicate(timeout=timeout)[0] == b"/bin/sh\n"
        assert ssh_client.returncode == 0


class Test:
    # When include_pk is False, we're testing for
    # https://github.com/warp-tech/warpgate/issues/972
    # where the SSH server fails to offer keyboard-interactive authentication
    # when no OTP credential is present.
    @pytest.mark.parametrize("include_pk", [True, False])
    @pytest.mark.asyncio
    async def test(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
        shared_wg: WarpgateProcess,
        include_pk: bool,
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )

        wait_port(ssh_port)

        user, ssh_target = setup_user_and_target(
            f"https://localhost:{shared_wg.http_port}", ssh_port, include_pk=include_pk
        )
        await log_in_through_the_browser(
            processes, shared_wg, user, ssh_target, timeout, scope="Once"
        )

    @pytest.mark.asyncio
    async def test_public_key_offer_does_not_log_in(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        timeout,
    ):
        # A remembered approval meets this user's policy before the client has
        # proven anything. Offering a key the user does not have must not start
        # a target session. The grace period is a global parameter, so the test
        # uses its own node
        wg = processes.start_wg()
        wait_port(wg.http_port, recv=False)
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)

        url = f"https://localhost:{wg.http_port}"
        with admin_client(url) as api:
            api.update_parameters(default_params(web_approval_grace_period_seconds=300))
        user, ssh_target = setup_user_and_target(url, ssh_port, include_pk=False)
        await log_in_through_the_browser(
            processes, wg, user, ssh_target, timeout, scope="Target"
        )

        offset = wg.log_path.stat().st_size
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(wg.ssh_port),
            "-o",
            "IdentityFile=ssh-keys/id_ed25519",
            "-o",
            "PreferredAuthentications=publickey",
            "true",
        )
        ssh_client.communicate(timeout=timeout)
        assert ssh_client.returncode != 0
        log = wg.log_path.read_text()[offset:]
        assert "Client offers public key auth" in log
        assert "TargetSessionStarted" not in log, (
            "a public key offer started a target session"
        )
