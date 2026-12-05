import ipaddress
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
from .util import mysql_client_opts, mysql_client_ssl_opt, wait_mysql_port, wait_port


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
def private_mysql_server(tmp_path, processes: ProcessManager):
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
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "ca.pem").write_bytes(ca_pem)
    (tmp_path / "server.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "server.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    # The container's mysql user may have a different UID from the test runner.
    tmp_path.chmod(0o755)
    for name in ("ca.pem", "server.pem", "server.key"):
        (tmp_path / name).chmod(0o644)
    db_port = processes.start_mysql_server(
        "--ssl-ca=/certs/ca.pem",
        "--ssl-cert=/certs/server.pem",
        "--ssl-key=/certs/server.key",
        extra_docker_args=("-v", f"{tmp_path}:/certs:ro"),
    )
    wait_mysql_port(db_port)
    return db_port, ca_pem.decode()


def _query_target(
    processes: ProcessManager, shared_wg: WarpgateProcess, db_port, timeout,
    **tls_options,
):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
        api.add_user_role(user.id, role.id)
        target = api.create_target(sdk.TargetDataRequest(
            name=f"mysql-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(sdk.TargetOptionsTargetMySqlOptions(
                kind="MySql",
                host="localhost",
                port=db_port,
                username="root",
                auth=sdk.DatabaseTargetAuth(
                    sdk.DatabaseTargetAuthDatabaseTargetPasswordAuth(
                        kind="Password", password="123",
                    )
                ),
                tls=sdk.Tls(mode=sdk.TlsMode.REQUIRED, verify=True, **tls_options),
            )),
        ))
        api.add_target_role(target.id, role.id)

    wait_port(shared_wg.mysql_port, recv=False)
    client = processes.start(
        [
            "mysql",
            "--user",
            f"{user.username}#{target.name}",
            "-p123",
            "--host",
            "127.0.0.1",
            "--port",
            str(shared_wg.mysql_port),
            *mysql_client_opts,
            mysql_client_ssl_opt,
            "--batch",
            "--skip-column-names",
            "db",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    output, error = client.communicate(b"SELECT 1;\n", timeout=timeout)
    return client.returncode, output, error


def test_private_ca_trusted(processes, shared_wg, private_mysql_server, timeout):
    port, ca = private_mysql_server
    code, output, error = _query_target(processes, shared_wg, port, timeout, ca=ca)
    assert code == 0, (output, error)
    assert b"1" in output.splitlines(), (output, error)


def test_private_ca_missing_is_rejected(
    processes, shared_wg, private_mysql_server, timeout,
):
    port, _ = private_mysql_server
    code, output, error = _query_target(processes, shared_wg, port, timeout)
    assert code != 0, (output, error)


def test_wrong_ca_is_rejected(processes, shared_wg, private_mysql_server, timeout):
    port, _ = private_mysql_server
    _, wrong_ca = _make_ca()
    ca = wrong_ca.public_bytes(serialization.Encoding.PEM).decode()
    code, output, error = _query_target(processes, shared_wg, port, timeout, ca=ca)
    assert code != 0, (output, error)
