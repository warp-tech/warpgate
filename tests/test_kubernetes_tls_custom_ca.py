import subprocess
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .api_client import admin_client, sdk


def _make_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"CA-{uuid4()}")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _provision_kubernetes_target(shared_wg, k3s, **tls_options):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"), _request_timeout=10
        )
        user = api.create_user(
            sdk.CreateUserRequest(username=f"user-{uuid4()}"), _request_timeout=10
        )
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123"), _request_timeout=10
        )
        api.add_user_role(user.id, role.id, _request_timeout=10)
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"k8s-tls-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetKubernetesOptions(
                        kind="Kubernetes",
                        cluster_url=f"https://127.0.0.1:{k3s.port}",
                        tls=sdk.Tls(
                            mode=sdk.TlsMode.REQUIRED, verify=True, **tls_options
                        ),
                        impersonation=sdk.KubernetesImpersonation.OFF,
                        auth=sdk.KubernetesTargetAuth(
                            sdk.KubernetesTargetAuthKubernetesTargetTokenAuth(
                                kind="Token", token=k3s.token
                            )
                        ),
                    )
                ),
            ),
            _request_timeout=10,
        )
        api.add_target_role(target.id, role.id, _request_timeout=10)
    return user, target.name, url


def _issue_user_token(session, url, user):
    response = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": user.username, "password": "123"},
        timeout=10,
    )
    assert response.status_code == 201, response.text
    response = session.post(
        f"{url}/@warpgate/api/profile/api-tokens",
        json={
            "label": f"k8s-tls-{uuid4()}",
            "expiry": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        },
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["secret"]


def _request_target(shared_wg, k3s, **tls_options):
    user, target_name, url = _provision_kubernetes_target(
        shared_wg, k3s, **tls_options
    )
    with requests.Session() as session:
        # This disables verification only for the incoming Warpgate certificate.
        session.verify = False
        token = _issue_user_token(session, url, user)
        return session.get(
            f"https://127.0.0.1:{shared_wg.kubernetes_port}"
            f"/{target_name}/api/v1/namespaces",
            headers={"Authorization": f"Bearer {token}"},
            allow_redirects=False,
            timeout=10,
        )


def test_private_ca_trusted(processes, shared_wg):
    k3s = processes.shared_k3s()
    ca = subprocess.check_output(
        [
            "docker", "exec", k3s.container_name, "cat",
            "/var/lib/rancher/k3s/server/tls/server-ca.crt",
        ],
        timeout=10,
    ).decode()
    response = _request_target(shared_wg, k3s, ca=ca)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["kind"] == "NamespaceList"
    assert any(item["metadata"]["name"] == "default" for item in body["items"])


def test_private_ca_missing_is_rejected(processes, shared_wg):
    k3s = processes.shared_k3s()
    response = _request_target(shared_wg, k3s)
    assert 500 <= response.status_code <= 599, response.text


def test_wrong_ca_is_rejected(processes, shared_wg):
    k3s = processes.shared_k3s()
    _, wrong_ca = _make_ca()
    ca = wrong_ca.public_bytes(serialization.Encoding.PEM).decode()
    response = _request_target(shared_wg, k3s, ca=ca)
    assert 500 <= response.status_code <= 599, response.text
