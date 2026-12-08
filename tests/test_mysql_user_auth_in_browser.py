import asyncio
import os
import re
import subprocess
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from uuid import UUID

import aiohttp
import pytest

from .api_client import admin_client, sdk
from .approval_util import create_mysql_target, create_password_user
from .conftest import ProcessManager, WarpgateProcess
from .util import mysql_client_opts, mysql_client_ssl_opt, wait_mysql_port, wait_port


@pytest.fixture
def mysql_browser(processes: ProcessManager, shared_wg: WarpgateProcess, timeout):
    db_port = processes.start_mysql_server()
    url = f"https://localhost:{shared_wg.http_port}"

    def setup(require_password=False):
        with admin_client(url) as api:
            user, role = create_password_user(api)
            kinds = [sdk.CredentialKind.WEBUSERAPPROVAL]
            if require_password:
                kinds.insert(0, sdk.CredentialKind.PASSWORD)
            api.update_user(
                user.id,
                sdk.UserDataRequest(
                    username=user.username,
                    credential_policy=sdk.UserRequireCredentialsPolicy(mysql=kinds),
                ),
            )
            target = create_mysql_target(api, role, db_port, require_approval=False)
            other = create_mysql_target(api, role, db_port, require_approval=False)
        return user, target, other

    wait_mysql_port(db_port)
    wait_port(shared_wg.mysql_port, recv=False)

    async def query(user, target, password=None):
        # Ignore client configuration and inherited passwords on reconnect.
        env = os.environ.copy()
        env.pop("MYSQL_PWD", None)
        client = processes.start(
            [
                "mysql",
                "--no-defaults",
                "--user", f"{user.username}#{target.name}",
                *([f"--password={password}"] if password is not None else ["--skip-password"]),
                "--host", "127.0.0.1",
                "--port", str(shared_wg.mysql_port),
                *mysql_client_opts,
                mysql_client_ssl_opt,
                "--batch",
                "--skip-column-names",
                "--execute", "select 1",
                "db",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # communicate reaps the process before any browser decision.
        with client.stdout, client.stderr:
            try:
                stdout, stderr = await asyncio.to_thread(client.communicate, timeout=timeout)
            except subprocess.TimeoutExpired:
                client.kill()
                await asyncio.to_thread(client.communicate, timeout=timeout)
                raise
        return client.returncode, stdout, stderr

    return url, setup, query


def assert_denied(result):
    code, stdout, stderr = result
    assert code != 0, (stdout, stderr)
    assert not stdout.strip(), (stdout, stderr)
    assert b"ERROR 1045 (28000)" in stderr, stderr


def approval_id(result):
    assert_denied(result)
    stderr = result[2].decode("utf-8", errors="replace")
    match = re.search(r"https?://[^\s<>\"']+/@warpgate#/login/[0-9a-f-]{36}", stderr)
    assert match, stderr
    link = urlsplit(match.group())
    assert link.scheme == "https" and link.netloc, stderr
    assert link.path == "/@warpgate", stderr
    auth_id = link.fragment.removeprefix("/login/")
    assert str(UUID(auth_id)) == auth_id, stderr
    return auth_id


@asynccontextmanager
async def browser_session(url, user, timeout):
    async with aiohttp.ClientSession(
        headers={"Host": urlsplit(url).netloc},
        timeout=aiohttp.ClientTimeout(total=timeout),
    ) as session:
        async with session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user.username, "password": "123"},
            ssl=False,
        ) as response:
            assert response.status == 201, await response.text()
        yield session


async def decide(session, url, auth_id, timeout, approve=True):
    endpoint = f"{url}/@warpgate/api/auth/state/{auth_id}"
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        async with session.get(endpoint, ssl=False) as response:
            assert response.status in (200, 404), await response.text()
            if response.status == 200:
                state = await response.json()
                assert state["id"] == auth_id
                assert state["protocol"] == "MySQL"
                assert state["state"] == "WebUserApprovalNeeded"
                break
        assert asyncio.get_running_loop().time() < deadline, auth_id
        await asyncio.sleep(0.25)
    action = "approve" if approve else "reject"
    kwargs = {"json": {"scope": "Once"}} if approve else {}
    async with session.post(f"{endpoint}/{action}", ssl=False, **kwargs) as response:
        assert response.status == 200, await response.text()


@pytest.mark.asyncio
@pytest.mark.parametrize("require_password", [False, True], ids=["web-only", "password-and-web"])
async def test_approve_once(mysql_browser, timeout, require_password):
    url, setup, query = mysql_browser
    user, target, _ = setup(require_password)
    decision_timeout = max(15, timeout * 3)
    async with browser_session(url, user, timeout) as session:
        first = await query(user, target, "123" if require_password else None)
        # The browser and MySQL connections use the same shared_wg node. Its
        # approve endpoint applies the decision to the local auth state before
        # returning, so the first reconnect must succeed without polling MySQL.
        await decide(session, url, approval_id(first), decision_timeout)
        result = await query(user, target)
        assert result[0] == 0, result
        assert result[1].strip() == b"1", result

        # Even if this creates a new pending request, SQL must not execute.
        assert_denied(await query(user, target))


@pytest.mark.asyncio
async def test_approval_is_isolated_by_target(mysql_browser, timeout):
    url, setup, query = mysql_browser
    user, target, other = setup()
    async with browser_session(url, user, timeout) as session:
        first = await query(user, target)
        await decide(session, url, approval_id(first), max(15, timeout * 3))

        # A grant for this target must neither authorize nor be spent by another.
        assert_denied(await query(user, other))
        result = await query(user, target)
        assert result[0] == 0, result
        assert result[1].strip() == b"1", result


@pytest.mark.asyncio
async def test_reject(mysql_browser, timeout):
    url, setup, query = mysql_browser
    user, target, _ = setup()
    decision_timeout = max(15, timeout * 3)
    async with browser_session(url, user, timeout) as session:
        request = approval_id(await query(user, target))
        await decide(session, url, request, decision_timeout, approve=False)

        # Wait until rejection releases the retained request. Every reconnect
        # must fail, including the one that can finally ask for a new approval.
        deadline = asyncio.get_running_loop().time() + decision_timeout
        while True:
            result = await query(user, target)
            assert_denied(result)
            if re.search(rb"https?://", result[2]):
                assert approval_id(result) != request
                break
            assert asyncio.get_running_loop().time() < deadline, result
            await asyncio.sleep(0.25)
