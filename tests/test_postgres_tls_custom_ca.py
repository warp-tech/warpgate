import ipaddress
import os
import subprocess
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .util import wait_port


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
def private_postgres_server(processes: ProcessManager, tmp_path):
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
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (tmp_path / "server.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "server.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    port = processes.start_postgres_server(ssl_dir=tmp_path)
    return port, ca_cert.public_bytes(serialization.Encoding.PEM).decode()


def _query_target(
    processes: ProcessManager, shared_wg: WarpgateProcess, port, timeout, **tls_options
):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
        api.add_user_role(user.id, role.id)
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"postgres-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetPostgresOptions(
                        kind="Postgres",
                        protocol_version=sdk.PostgresProtocolVersion.ENUM_3_DOT_2,
                        host="localhost",
                        port=port,
                        username="user",
                        auth=sdk.DatabaseTargetAuth(
                            sdk.DatabaseTargetAuthDatabaseTargetPasswordAuth(
                                kind="Password", password="123",
                            )
                        ),
                        tls=sdk.Tls(
                            mode=sdk.TlsMode.REQUIRED, verify=True, **tls_options
                        ),
                    )
                ),
            )
        )
        api.add_target_role(target.id, role.id)

    wait_port(port, recv=False)
    wait_port(shared_wg.postgres_port, recv=False)
    client = processes.start(
        [
            "psql", "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1",
            "--host", "127.0.0.1",
            "--port", str(shared_wg.postgres_port),
            "--user", f"{user.username}#{target.name}",
            "--dbname", "db", "--command", "SELECT 1",
        ],
        env={**os.environ, "PGPASSWORD": "123"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout, stderr = client.communicate(timeout=timeout)
    return client.returncode, stdout, stderr


def test_private_ca_trusted(processes, shared_wg, private_postgres_server, timeout):
    port, ca = private_postgres_server
    code, stdout, stderr = _query_target(processes, shared_wg, port, timeout, ca=ca)
    assert code == 0, stderr
    assert stdout.strip() == b"1", (stdout, stderr)


def test_private_ca_missing_is_rejected(
    processes, shared_wg, private_postgres_server, timeout
):
    port, _ = private_postgres_server
    code, stdout, stderr = _query_target(processes, shared_wg, port, timeout)
    assert code != 0, (stdout, stderr)
    assert b"1" not in stdout.splitlines(), (stdout, stderr)


def test_wrong_ca_is_rejected(processes, shared_wg, private_postgres_server, timeout):
    port, _ = private_postgres_server
    _, wrong_ca = _make_ca()
    ca = wrong_ca.public_bytes(serialization.Encoding.PEM).decode()
    code, stdout, stderr = _query_target(processes, shared_wg, port, timeout, ca=ca)
    assert code != 0, (stdout, stderr)
    assert b"1" not in stdout.splitlines(), (stdout, stderr)
