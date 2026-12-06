from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import tempfile
import time
from uuid import uuid4

from .api_client import admin_client, sdk
from .test_ssh_proto import setup_user_and_target
from .util import wait_port


def _log_value(entry, key):
    raw = (entry.values or {}).get(key)
    return None if raw is None else str(raw).strip('"')


def _poll(read, predicate, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        entries = read()
        if predicate(entries):
            return entries
        assert time.monotonic() < deadline, [entry.values for entry in entries]
        time.sleep(0.5)


@contextmanager
def _sftp(processes, wg, user, target, timeout, cleanup):
    def run(commands):
        client = processes.start(
            [
                "sftp", "-b", "-", "-P", str(wg.ssh_port),
                "-o", f"User={user.username}:{target.name}",
                "-o", "IdentitiesOnly=yes",
                "-o", "IdentityFile=ssh-keys/id_ed25519",
                "-o", "PreferredAuthentications=publickey",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ControlMaster=no",
                "-o", "ControlPath=none",
                "localhost",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = client.communicate(
                input=("\n".join(commands) + "\n").encode(), timeout=timeout
            )
        except subprocess.TimeoutExpired:
            client.kill()
            client.communicate(timeout=timeout)
            raise
        assert client.returncode == 0, (stdout, stderr)

    try:
        yield run
    finally:
        run(cleanup)


def test_ssh_sftp_audit(processes, wg_c_ed25519_pubkey, timeout):
    # Global parameters must never affect shared_wg or other tests.
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
    url = f"https://localhost:{wg.http_port}"
    path = f"/tmp/warpgate-sftp-audit-{uuid4()}"
    renamed, directory, missing = path + "-renamed", path + "-dir", path + "-missing"
    disabled = path + "-disabled"
    marker = f"private-file-contents-{uuid4()}"
    payload = marker.encode()

    with admin_client(url) as api:
        assert api.get_parameters().sftp_audit is False
        api.update_parameters(sdk.ParameterUpdate(sftp_audit=True))
        assert api.get_parameters().sftp_audit is True

        def read_logs():
            entries = api.get_logs(sdk.GetLogsRequest(username=user.username, limit=200))
            # Inspect all returned entries, including generic session logs.
            assert marker not in json.dumps(
                [entry.to_dict() for entry in entries], default=str
            )
            return entries

        def matches(entries, event_type, **fields):
            return [
                entry for entry in entries
                if _log_value(entry, "_type") == event_type
                and _log_value(entry, "user_id") == str(user.id)
                and _log_value(entry, "username") == user.username
                and _log_value(entry, "target_id") == str(target.id)
                and _log_value(entry, "target_name") == target.name
                and all(_log_value(entry, key) == str(value) for key, value in fields.items())
            ]

        cleanup = [f'-rm "{p}"' for p in (path, renamed, disabled)]
        cleanup.append(f'-rmdir "{directory}"')
        with tempfile.TemporaryDirectory(prefix="warpgate-sftp-audit-") as tmp, _sftp(
            processes, wg, user, target, timeout, cleanup
        ) as sftp:
            source, downloaded = Path(tmp) / "source", Path(tmp) / "downloaded"
            source.write_bytes(payload)
            sftp([
                f'put "{source}" "{path}"',
                f'get "{path}" "{downloaded}"',
                f'rename "{path}" "{renamed}"',
                f'chmod 640 "{renamed}"',
                f'mkdir "{directory}"',
                f'rmdir "{directory}"',
                # OpenSSH's '-' prefix suppresses batch abort for this command.
                # The following rm must still succeed on the same channel.
                f'-rm "{missing}"',
                f'rm "{renamed}"',
            ])
            assert downloaded.read_bytes() == payload

            expected = [
                ("SftpFileOpened1", dict(path=path, flags=26)),  # WRITE | CREAT | TRUNC
                ("SftpFileOpened1", dict(path=path, flags=1)),  # READ
                ("SftpFileClosed1", dict(path=path, bytes_read=0, bytes_written=len(payload))),
                ("SftpFileClosed1", dict(path=path, bytes_read=len(payload), bytes_written=0)),
                ("SftpPathRenamed1", dict(path=path, new_path=renamed)),
                ("SftpAttrsChanged1", dict(path=renamed)),
                ("SftpDirCreated1", dict(path=directory, mode=0o777)),
                ("SftpPathRemoved1", dict(path=directory, directory="true")),
                ("SftpPathRemoved1", dict(path=renamed, directory="false")),
            ]
            entries = _poll(
                read_logs,
                lambda rows: all(
                    matches(rows, kind, result_code=0, **fields)
                    for kind, fields in expected
                ) and bool(matches(rows, "SftpPathRemoved1", path=missing)),
            )
            for kind, fields in expected:
                assert len(matches(entries, kind, result_code=0, **fields)) == 1
            # OpenSSH may preserve file type bits in the SETSTAT permissions.
            changed = matches(entries, "SftpAttrsChanged1", path=renamed, result_code=0)
            assert int(_log_value(changed[0], "mode")) & 0o7777 == 0o640
            failed = matches(entries, "SftpPathRemoved1", path=missing)
            assert len(failed) == 1
            assert int(_log_value(failed[0], "result_code")) != 0

            completed = _poll(
                read_logs, lambda rows: bool(matches(rows, "TargetSessionEnded1"))
            )
            previous_sessions = {
                _log_value(entry, "session_id")
                for entry in matches(completed, "TargetSessionEnded1")
            }
            assert len(previous_sessions) == 1
            session = next(iter(previous_sessions))
            assert {
                _log_value(entry, "session_id")
                for entry in matches(completed, "TargetSessionStarted1")
            } == {session}
            # Database logging moves the SFTP "session" field into entry.session_id.
            for kind, fields in expected:
                event = matches(entries, kind, result_code=0, **fields)[0]
                assert str(event.session_id) == session
                assert _log_value(event, "session_id") == session
            assert str(failed[0].session_id) == session
            assert _log_value(failed[0], "session_id") == session
            api.update_parameters(sdk.ParameterUpdate(sftp_audit=False))
            assert api.get_parameters().sftp_audit is False
            # A fresh OpenSSH invocation opens a new connection and SFTP channel.
            sftp([
                f'put "{source}" "{disabled}"',
                f'get "{disabled}" "{downloaded}"',
                f'rm "{disabled}"',
            ])
            assert downloaded.read_bytes() == payload

            def new_sessions(rows):
                return {
                    _log_value(entry, "session_id")
                    for entry in matches(rows, "TargetSessionEnded1")
                } - previous_sessions

            # Wait for the new session to finish before checking audit absence.
            entries = _poll(read_logs, lambda rows: bool(new_sessions(rows)))
            sessions = new_sessions(entries)
            deadline = time.monotonic() + 5
            while True:
                for entry in entries:
                    if (_log_value(entry, "_type") or "").startswith("Sftp"):
                        assert str(entry.session_id) not in sessions
                        assert _log_value(entry, "path") != disabled
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.5)
                entries = read_logs()
