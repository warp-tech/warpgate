import subprocess
from base64 import b64decode
from pathlib import Path
from textwrap import dedent
from uuid import uuid4

import pyotp
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_http_common import echo_server_port  # noqa: F401
from .util import wait_port


def test_target_require_mfa(
    processes: ProcessManager,
    wg_c_ed25519_pubkey: Path,
    otp_key_base32: str,
    otp_key_base64: str,
    timeout,
    shared_wg: WarpgateProcess,
):
    ssh_port = processes.start_ssh_server(
        trusted_keys=[wg_c_ed25519_pubkey.read_text()]
    )
    wait_port(ssh_port)

    with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
        original_mfa_enforcement = api.get_parameters().mfa_enforcement
        try:
            api.update_parameters(
                sdk.ParameterUpdate(mfa_enforcement=sdk.MfaEnforcement.OFF)
            )
            assert api.get_parameters().mfa_enforcement == sdk.MfaEnforcement.OFF

            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            password = "target-mfa-password"
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password=password)
            )
            api.create_otp_credential(
                user.id,
                sdk.NewOtpCredential(secret_key=list(b64decode(otp_key_base64))),
            )
            api.update_user(
                user.id,
                sdk.UserDataRequest(
                    username=user.username,
                    credential_policy=sdk.UserRequireCredentialsPolicy(ssh=["Password"]),
                ),
            )
            api.add_user_role(user.id, role.id)

            targets = []
            for require_mfa in (True, False):
                target = api.create_target(
                    sdk.TargetDataRequest(
                        name=f"ssh-{uuid4()}",
                        require_approval=False,
                        require_mfa=require_mfa,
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
                api.add_target_role(target.id, role.id)
                assert api.get_target(target.id).require_mfa == require_mfa
                targets.append(target)

            protected, ordinary = targets
            for target, allowed in ((protected, False), (ordinary, True)):
                client = processes.start_ssh_client(
                    f"{user.username}:{target.name}@localhost",
                    "-p",
                    str(shared_wg.ssh_port),
                    "-i",
                    "/dev/null",
                    "-o",
                    "PreferredAuthentications=password",
                    "ls",
                    "/bin/sh",
                    password=password,
                    stderr=subprocess.PIPE,
                )
                stdout, stderr = client.communicate(timeout=timeout)
                if allowed:
                    assert client.returncode == 0, stdout + stderr
                    assert stdout == b"/bin/sh\n", stdout + stderr
                else:
                    assert client.returncode == 255, stdout + stderr
                    assert b"/bin/sh" not in stdout, stdout + stderr
                    assert b"Permission denied" in stderr, stdout + stderr

            # Use a terminal dialogue: the askpass helper supplies only one
            # constant password and cannot answer a separate OTP challenge.
            script = dedent(
                f"""
                set timeout {max(1, timeout - 2)}
                spawn -noecho ssh {user.username}:{protected.name}@localhost -p {shared_wg.ssh_port} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o IdentityFile=/dev/null -o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=1 {{printf '%s%s\\n' target-mfa- verified}}

                expect {{
                    "password:" {{ send -- "{password}\\r" }}
                    eof {{ exit 1 }}
                    timeout {{ exit 124 }}
                }}
                expect {{
                    "One-time password:" {{ send -- "12345678\\r" }}
                    eof {{ exit 2 }}
                    timeout {{ exit 124 }}
                }}
                # An invalid OTP must prompt again without running the command.
                expect {{
                    "target-mfa-verified" {{ exit 4 }}
                    "One-time password:" {{ send -- "{pyotp.TOTP(otp_key_base32).now()}\\r" }}
                    eof {{ exit 2 }}
                    timeout {{ exit 124 }}
                }}
                # Match a complete output line, then verify the remote exit status.
                expect {{
                    -re {{(^|\\r?\\n)target-mfa-verified\\r?\\n}} {{}}
                    eof {{ exit 5 }}
                    timeout {{ exit 124 }}
                }}
                expect {{
                    eof {{}}
                    timeout {{ exit 124 }}
                }}
                set result [wait]
                if {{[lindex $result 2] != 0}} {{ exit 3 }}
                exit [lindex $result 3]
                """
            )
            client = processes.start(
                ["expect"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, stderr = client.communicate(script.encode(), timeout=timeout)
            assert client.returncode == 0, stdout + stderr
            assert b"target-mfa-verified" in stdout.splitlines(), stdout + stderr
        finally:
            api.update_parameters(
                sdk.ParameterUpdate(mfa_enforcement=original_mfa_enforcement)
            )


def test_http_target_require_mfa(
    otp_key_base32: str,
    otp_key_base64: str,
    echo_server_port: int,
    shared_wg: WarpgateProcess,
):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        original_mfa_enforcement = api.get_parameters().mfa_enforcement
        try:
            api.update_parameters(
                sdk.ParameterUpdate(mfa_enforcement=sdk.MfaEnforcement.OFF)
            )
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            password = "target-mfa-password"
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password=password)
            )
            api.create_otp_credential(
                user.id,
                sdk.NewOtpCredential(secret_key=list(b64decode(otp_key_base64))),
            )
            api.update_user(
                user.id,
                sdk.UserDataRequest(
                    username=user.username,
                    credential_policy=sdk.UserRequireCredentialsPolicy(http=["Password"]),
                ),
            )
            api.add_user_role(user.id, role.id)
            targets = []
            for require_mfa in (True, False):
                target = api.create_target(
                    sdk.TargetDataRequest(
                        name=f"http-{uuid4()}",
                        require_approval=False,
                        require_mfa=require_mfa,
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
                api.add_target_role(target.id, role.id)
                assert api.get_target(target.id).require_mfa == require_mfa
                targets.append(target)

            protected, ordinary = targets
            session = requests.Session()
            session.verify = False
            response = session.post(
                f"{url}/@warpgate/api/auth/login",
                json={"username": user.username, "password": password},
            )
            assert response.status_code // 100 == 2
            path = "/target-mfa-echo"
            response = session.get(
                f"{url}{path}", params={"warpgate-target": ordinary.name},
                allow_redirects=False,
            )
            assert response.status_code == 200
            assert response.json()["path"] == path

            protected_url = f"{url}{path}?warpgate-target={protected.name}"
            response = session.get(
                protected_url, headers={"Accept": "text/html"}, allow_redirects=False
            )
            assert response.status_code == 307
            assert response.headers["Location"].startswith("/@warpgate#/login?next=")
            response = session.get(f"{url}/@warpgate/api/auth/state")
            assert response.status_code == 200
            assert response.json()["state"] == "OtpNeeded"

            totp = pyotp.TOTP(otp_key_base32)
            invalid_otp = "00000000"
            assert invalid_otp != totp.now()
            response = session.post(
                f"{url}/@warpgate/api/auth/otp", json={"otp": invalid_otp}
            )
            assert response.status_code // 100 != 2
            response = session.get(
                protected_url, headers={"Accept": "text/html"}, allow_redirects=False
            )
            assert response.status_code == 307
            assert response.headers["Location"].startswith("/@warpgate#/login?next=")
            response = session.post(
                f"{url}/@warpgate/api/auth/otp", json={"otp": totp.now()}
            )
            assert response.status_code // 100 == 2
            response = session.get(protected_url, allow_redirects=False)
            assert response.status_code == 200
            assert response.json()["path"] == path
        finally:
            api.update_parameters(
                sdk.ParameterUpdate(mfa_enforcement=original_mfa_enforcement)
            )
