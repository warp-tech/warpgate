import json
import os
import subprocess
import time
from uuid import uuid4

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import wait_port


def test_postgres_log_query_results(processes: ProcessManager, timeout):
    db_port = processes.start_postgres_server()
    wg = processes.start_wg(config_patch={"log": {"format": "json"}})
    wait_port(wg.http_port, recv=False, timeout=timeout, for_process=wg.process)
    wait_port(wg.postgres_port, recv=False, timeout=timeout, for_process=wg.process)
    wait_port(db_port, recv=False, timeout=timeout)
    assert wg.log_path is not None

    targets = {}
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        api.add_user_role(user.id, role.id)
        for enabled in (False, True):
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
                            port=db_port,
                            username="user",
                            log_query_results=enabled,
                            auth=sdk.DatabaseTargetAuth(
                                sdk.DatabaseTargetAuthDatabaseTargetPasswordAuth(
                                    kind="Password", password="123"
                                )
                            ),
                            tls=sdk.Tls(mode=sdk.TlsMode.PREFERRED, verify=False),
                        )
                    ),
                )
            )
            api.add_target_role(target.id, role.id)
            targets[enabled] = target

    queries = {}
    for enabled in (False, True):
        query = f"select 1 as a, 'x' as b /* log-query-results-{uuid4()} */"
        queries[enabled] = query
        client = processes.start(
            [
                "psql",
                "--no-psqlrc",
                "--no-password",
                "--set",
                "ON_ERROR_STOP=1",
                "--tuples-only",
                "--no-align",
                "--user",
                f"{user.username}#{targets[enabled].name}",
                "--host",
                "127.0.0.1",
                "--port",
                str(wg.postgres_port),
                "--dbname",
                "db",
                "--command",
                query,
            ],
            env={**os.environ, "PGPASSWORD": "123"},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout, stderr = client.communicate(timeout=timeout)
        assert client.returncode == 0, (stdout, stderr)
        assert stdout.strip() == b"1|x", (stdout, stderr)

    deadline = time.monotonic() + timeout
    while True:
        # The tee can expose a partial final line. Parse only complete lines,
        # and re-read on the next poll so no partial event is lost.
        entries = [
            json.loads(line)
            for line in wg.log_path.read_text().splitlines(keepends=True)
            if line.endswith("\n") and line.strip()
        ]
        query_logs = {
            enabled: [
                entry
                for entry in entries
                if entry.get("message") == "Query"
                and entry.get("query") == query
            ]
            for enabled, query in queries.items()
        }
        results = [
            entry
            for entry in entries
            if entry.get("message") == "Query result"
        ]
        enabled_results = [
            entry
            for entry in results
            if query_logs[True]
            and entry.get("session") == query_logs[True][0]["session"]
        ]
        if all(query_logs.values()) and enabled_results:
            break
        assert wg.process.poll() is None, "Warpgate exited while awaiting logs"
        assert time.monotonic() < deadline, (
            f"Timed out awaiting query logs and enabled result: {query_logs=}, "
            f"{results=}"
        )
        time.sleep(0.05)

    for logs in query_logs.values():
        assert len(logs) == 1, logs
        assert logs[0]["session"]
    disabled_session = query_logs[False][0]["session"]
    enabled_query = query_logs[True][0]
    assert enabled_query["session"] != disabled_session
    assert not [
        entry
        for entry in results
        if entry.get("session") == disabled_session
    ], "Disabled target emitted a result entry"

    assert len(enabled_results) == 1, enabled_results
    result = enabled_results[0]
    assert result["session"] == enabled_query["session"]
    assert json.loads(result["columns"]) == ["a", "b"]
    assert json.loads(result["rows"]) == [[{"text": "1"}, {"text": "x"}]]
    assert int(result["row_count"]) == 1
    assert result["command_tag"] == "SELECT 1"
    assert result["truncated"] == "false"
