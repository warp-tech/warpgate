from asyncio import subprocess
from base64 import b64decode
import time
from uuid import uuid4
import paramiko
import pyotp
import pytest
from pathlib import Path
from textwrap import dedent

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .util import wait_port


def setup_user_and_target(
    processes,
    wg,
    wg_c_ed25519_pubkey,
    otp_key_base64,
    ssh_policy=(("PublicKey", "Totp"),),
):
    """A user with a public key and a one-time password who needs
    `ssh_policy` to log in, and an SSH target they may use"""
    ssh_port = processes.start_ssh_server(
        trusted_keys=[wg_c_ed25519_pubkey.read_text()]
    )

    wait_port(ssh_port)

    url = f"https://localhost:{wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"),
        )
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_public_key_credential(
            user.id,
            sdk.NewPublicKeyCredential(
                label="Public Key",
                openssh_public_key=open("ssh-keys/id_ed25519.pub").read().strip(),
            ),
        )
        api.create_otp_credential(
            user.id,
            sdk.NewOtpCredential(
                secret_key=list(b64decode(otp_key_base64)),
            ),
        )
        api.update_user(
            user.id,
            sdk.UserDataRequest(
                username=user.username,
                credential_policy=sdk.UserRequireCredentialsPolicy(
                    ssh=[list(combo) for combo in ssh_policy],
                ),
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


class Test:
    def test_otp(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        otp_key_base32: str,
        otp_key_base64: str,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey, otp_key_base64
        )
        totp = pyotp.TOTP(otp_key_base32)

        script = dedent(
            f"""
            set timeout {timeout - 5}

            spawn ssh {user.username}:{ssh_target.name}@localhost -p {shared_wg.ssh_port} -o StrictHostKeychecking=no -o UserKnownHostsFile=/dev/null  -o IdentitiesOnly=yes -o IdentityFile=ssh-keys/id_ed25519 -o PreferredAuthentications=publickey,keyboard-interactive ls /bin/sh

            expect {{
                "One-time password:" {{}}
                eof {{ exit 1; }}
                timeout {{ exit 3; }}
            }}
            sleep 0.5
            send "{totp.now()}\\r"

            expect {{
                "/bin/sh"  {{ exit 0; }}
                eof {{ exit 1; }}
                timeout {{ exit 3; }}
            }}
            """
        )

        ssh_client = processes.start(
            ["expect"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        output, stderr = ssh_client.communicate(script.encode(), timeout=timeout)
        assert ssh_client.returncode == 0, output + stderr

        script = dedent(
            f"""
            set timeout {timeout - 5}

            spawn ssh {user.username}:{ssh_target.name}@localhost -p {shared_wg.ssh_port} -o StrictHostKeychecking=no -o UserKnownHostsFile=/dev/null  -o IdentitiesOnly=yes -o IdentityFile=ssh-keys/id_ed25519 -o PreferredAuthentications=publickey,keyboard-interactive ls /bin/sh

            expect {{
                "One-time password:" {{}}
                eof {{ exit 1; }}
                timeout {{ exit 3; }}
            }}
            sleep 0.5
            send "12345678\\r"

            # A wrong code leaves TOTP pending, so Warpgate prompts again.
            expect {{
                "/bin/sh"  {{ exit 0; }}
                "One-time password:" {{ exit 2; }}
                eof {{ exit 1; }}
                timeout {{ exit 3; }}
            }}
            """
        )

        ssh_client = processes.start(
            ["expect"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        output, stderr = ssh_client.communicate(script.encode(), timeout=timeout)
        assert ssh_client.returncode == 2, output + stderr

    def test_login_after_the_session_was_closed_is_refused(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
        otp_key_base32: str,
        otp_key_base64: str,
        shared_wg: WarpgateProcess,
    ):
        # paramiko cannot follow one authentication method with another here
        user, ssh_target = setup_user_and_target(
            processes,
            shared_wg,
            wg_c_ed25519_pubkey,
            otp_key_base64,
            ssh_policy=[["Totp"]],
        )
        url = f"https://localhost:{shared_wg.http_port}"
        username = f"{user.username}:{ssh_target.name}"
        totp = pyotp.TOTP(otp_key_base32)

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.start_client()
            client_port = transport.sock.getsockname()[1]
            closed = []

            def answer_after_an_admin_close(title, instructions, prompts):
                with admin_client(url) as api:
                    (session,) = [
                        s
                        for s in api.get_sessions(active_only=True).items
                        if s.remote_address.endswith(f":{client_port}")
                    ]
                    api.close_session(session.id)
                closed.append(session.id)
                # The session handles the close first. Its connection stays
                # up for a few seconds after that
                time.sleep(0.5)
                return [totp.now()]

            with pytest.raises(paramiko.SSHException):
                transport.auth_interactive(username, answer_after_an_admin_close)
            # paramiko swallows an exception raised in the callback
            assert closed
        finally:
            transport.close()

        # A session gets its username when a login is evaluated as successful
        with admin_client(url) as api:
            assert not api.get_sessions(username=user.username).items
