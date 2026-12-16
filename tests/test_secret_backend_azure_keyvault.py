"""End-to-end tests for the Azure Key Vault secret backend.

These need a real key vault: there is no Key Vault emulator. Set the
environment below to run them; without it the whole module is skipped, which
is what CI does.

    WARPGATE_AZURE_TEST_KEYVAULT_URL   https://<name>.vault.azure.net
    WARPGATE_AZURE_TEST_SECRET_NAME    a secret holding "hunter2"
    WARPGATE_AZURE_TEST_SECRET_VERSION a version of that secret
    WARPGATE_AZURE_TEST_OTHER_SECRET   a secret outside the allowed names
    WARPGATE_AZURE_TEST_JSON_SECRET    a secret holding {"password": "hunter2"}

    # for the ServicePrincipal mode
    WARPGATE_AZURE_TEST_TENANT_ID
    WARPGATE_AZURE_TEST_CLIENT_ID
    WARPGATE_AZURE_TEST_CLIENT_SECRET

    # for the SSH certificate test: a host whose sshd trusts the signing key
    # as a user CA, the account to log in as, and the key's name in the vault
    WARPGATE_AZURE_TEST_SSH_HOST
    WARPGATE_AZURE_TEST_SSH_USER
    WARPGATE_AZURE_TEST_SSH_CA_KEY

`tests/azure-keyvault-e2e.sh` provisions all of this against a temporary
resource group and removes it afterwards.
"""

import os
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import wait_port

VAULT_URL = os.environ.get("WARPGATE_AZURE_TEST_KEYVAULT_URL")
SECRET_NAME = os.environ.get("WARPGATE_AZURE_TEST_SECRET_NAME")
SECRET_VERSION = os.environ.get("WARPGATE_AZURE_TEST_SECRET_VERSION")
OTHER_SECRET = os.environ.get("WARPGATE_AZURE_TEST_OTHER_SECRET")
JSON_SECRET = os.environ.get("WARPGATE_AZURE_TEST_JSON_SECRET")
TENANT_ID = os.environ.get("WARPGATE_AZURE_TEST_TENANT_ID")
CLIENT_ID = os.environ.get("WARPGATE_AZURE_TEST_CLIENT_ID")
CLIENT_SECRET = os.environ.get("WARPGATE_AZURE_TEST_CLIENT_SECRET")
SSH_HOST = os.environ.get("WARPGATE_AZURE_TEST_SSH_HOST")
SSH_USER = os.environ.get("WARPGATE_AZURE_TEST_SSH_USER")
SSH_CA_KEY = os.environ.get("WARPGATE_AZURE_TEST_SSH_CA_KEY")

pytestmark = pytest.mark.skipif(
    not (VAULT_URL and SECRET_NAME),
    reason="needs a real Azure key vault; see the module docstring",
)

TOKEN_HEADER = {"X-Warpgate-Token": "token-value"}
BACKEND = "kv-test"


def _credentials(mode):
    if mode == "ServicePrincipal":
        if not (TENANT_ID and CLIENT_ID and CLIENT_SECRET):
            pytest.skip("ServicePrincipal is not configured in the environment")
        return {
            "mode": "ServicePrincipal",
            "tenant_id": TENANT_ID,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        }
    if mode == "DeveloperTools":
        # Relies on an `az login` in the environment running the tests.
        return {"mode": "DeveloperTools"}
    raise AssertionError(f"unsupported mode {mode}")


def _backend(mode):
    return {
        "name": BACKEND,
        "backend_type": "azurekeyvault",
        "address": VAULT_URL,
        "auth": {"method": "Azure", "credentials": _credentials(mode)},
        "allowed_paths": [name for name in (SECRET_NAME, JSON_SECRET) if name],
    }


def _api(url, method, path, **kwargs):
    return requests.request(
        method,
        f"{url}/@warpgate/admin/api{path}",
        headers=TOKEN_HEADER,
        verify=False,
        **kwargs,
    )


def _start(processes: ProcessManager, mode):
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = f"https://localhost:{wg.http_port}"
    response = _api(url, "POST", "/secret-backends", json=_backend(mode))
    assert response.status_code == 201, response.text
    return wg, url, response.json()


def _resolve_status(url, reference):
    return _api(
        url, "POST", "/secret-backends/resolve-test", json={"reference": reference}
    ).status_code


@pytest.fixture(params=["ServicePrincipal", "DeveloperTools"])
def mode(request):
    return request.param


class TestSecretBackendAzureKeyVault:
    def test_health_check_passes(self, processes: ProcessManager, mode):
        _, url, backend = _start(processes, mode)
        health = _api(url, "POST", f"/secret-backends/{backend['id']}/health").json()
        assert health.get("error") is None, health["error"]

    def test_references_resolve(self, processes: ProcessManager, mode):
        _, url, _ = _start(processes, mode)
        assert _resolve_status(url, f"secret://{BACKEND}/{SECRET_NAME}") == 204
        if SECRET_VERSION:
            assert (
                _resolve_status(
                    url, f"secret://{BACKEND}/{SECRET_NAME}/{SECRET_VERSION}"
                )
                == 204
            )
        if JSON_SECRET:
            assert (
                _resolve_status(url, f"secret://{BACKEND}/{JSON_SECRET}#password")
                == 204
            )

    def test_bad_references_are_refused(self, processes: ProcessManager):
        _, url, _ = _start(processes, "ServicePrincipal")
        # A field of a secret that is not JSON
        assert _resolve_status(url, f"secret://{BACKEND}/{SECRET_NAME}#password") == 400
        if JSON_SECRET:
            # A field the JSON secret does not have
            assert _resolve_status(url, f"secret://{BACKEND}/{JSON_SECRET}#user") == 404
        # A version that does not exist
        assert (
            _resolve_status(url, f"secret://{BACKEND}/{SECRET_NAME}/{'0' * 32}") == 404
        )
        if OTHER_SECRET:
            # Exists and is readable, but not on the backend's allowed list
            assert _resolve_status(url, f"secret://{BACKEND}/{OTHER_SECRET}") == 403

    def test_client_secret_is_never_returned(self, processes: ProcessManager):
        _, url, created = _start(processes, "ServicePrincipal")
        assert created["auth"]["credentials"]["client_secret"] == ""
        response = _api(url, "GET", f"/secret-backends/{created['id']}")
        assert response.json()["auth"]["credentials"]["client_secret"] == ""
        assert CLIENT_SECRET not in response.text

    def test_a_blank_secret_keeps_the_stored_one(self, processes: ProcessManager):
        _, url, created = _start(processes, "ServicePrincipal")
        # Post the redacted form straight back, the way the UI would.
        request = {
            k: created[k]
            for k in ("name", "backend_type", "address", "auth", "allowed_paths")
        }
        response = _api(url, "PUT", f"/secret-backends/{created['id']}", json=request)
        assert response.status_code == 200, response.text
        assert _resolve_status(url, f"secret://{BACKEND}/{SECRET_NAME}") == 204

    def test_ssh_target_password_from_key_vault(
        self, processes: ProcessManager, timeout
    ):
        ssh_port = processes.start_ssh_server(root_password="hunter2")
        wait_port(ssh_port)
        wg, url, _ = _start(processes, "ServicePrincipal")
        wait_port(wg.ssh_port, for_process=wg.process)

        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            target = api.create_target(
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
                                sdk.SSHTargetAuthSshTargetPasswordAuth(
                                    kind="Password",
                                    password=f"secret://{BACKEND}/{SECRET_NAME}",
                                )
                            ),
                        )
                    ),
                )
            )
            api.add_target_role(target.id, role.id)

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "echo",
            "hello",
            password="123",
        )
        output = ssh_client.communicate(timeout=timeout)[0]
        assert b"hello" in output
        assert ssh_client.returncode == 0

    @pytest.mark.skipif(
        not (SSH_HOST and SSH_USER and SSH_CA_KEY),
        reason="needs a host that trusts the vault's signing key as a user CA",
    )
    def test_ssh_target_certificate_signed_by_key_vault(
        self, processes: ProcessManager, timeout
    ):
        wg = processes.start_wg()
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(wg.ssh_port, for_process=wg.process)
        url = f"https://localhost:{wg.http_port}"
        backend = {**_backend("ServicePrincipal")}
        backend["allowed_paths"] = [SSH_CA_KEY]
        response = _api(url, "POST", "/secret-backends", json=backend)
        assert response.status_code == 201, response.text

        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            target = api.create_target(
                sdk.TargetDataRequest(
                    name=f"ssh-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(
                        sdk.TargetOptionsTargetSSHOptions(
                            kind="Ssh",
                            allow_insecure_algos=False,
                            host=SSH_HOST,
                            port=22,
                            username=SSH_USER,
                            auth=sdk.SSHTargetAuth(
                                sdk.SSHTargetAuthSshTargetCertificateAuth(
                                    kind="Certificate",
                                    backend=BACKEND,
                                    role=SSH_CA_KEY,
                                )
                            ),
                        )
                    ),
                )
            )
            api.add_target_role(target.id, role.id)

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{target.name}@localhost",
            "-p",
            str(wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "echo",
            "hello",
            password="123",
        )
        output = ssh_client.communicate(timeout=timeout)[0]
        assert b"hello" in output
        assert ssh_client.returncode == 0
