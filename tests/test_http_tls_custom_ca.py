import http.server
import ipaddress
import json
import ssl
import threading
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tests.conftest import WarpgateProcess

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


@pytest.fixture
def private_https_server(tmp_path):
    ca_key, ca_cert = _make_ca()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        ]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "server.pem", tmp_path / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1], ca_cert.public_bytes(
                serialization.Encoding.PEM
            ).decode()
        finally:
            try:
                server.shutdown()
            finally:
                server.server_close()
                thread.join()


def _request_target(shared_wg: WarpgateProcess, port, **tls_options):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
        api.add_user_role(user.id, role.id)
        target = api.create_target(sdk.TargetDataRequest(
            name=f"https-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(sdk.TargetOptionsTargetHTTPOptions(
                kind="Http", headers={}, url=f"https://localhost:{port}",
                tls=sdk.Tls(mode=sdk.TlsMode.REQUIRED, verify=True, **tls_options),
            )),
        ))
        api.add_target_role(target.id, role.id)

    with requests.Session() as session:
        session.verify = False
        response = session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user.username, "password": "123"},
            timeout=10,
        )
        assert response.status_code == 201
        return session.get(
            f"{url}/some/path?warpgate-target={target.name}",
            allow_redirects=False, timeout=10,
        )


def test_private_ca_trusted(shared_wg: WarpgateProcess, private_https_server):
    port, ca = private_https_server
    response = _request_target(shared_wg, port, ca=ca)
    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["path"] == "/some/path"


def test_private_ca_missing_is_rejected(shared_wg: WarpgateProcess, private_https_server):
    port, _ = private_https_server
    assert _request_target(shared_wg, port).status_code >= 500


def test_wrong_ca_is_rejected(shared_wg: WarpgateProcess, private_https_server):
    port, _ = private_https_server
    _, wrong_ca = _make_ca()
    ca = wrong_ca.public_bytes(serialization.Encoding.PEM).decode()
    assert _request_target(shared_wg, port, ca=ca).status_code >= 500
