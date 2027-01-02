import asyncio
import socketserver
import threading
from uuid import uuid4

import aiohttp
import pytest

from .api_client import sdk
from .approval_util import create_password_user
from .conftest import WarpgateProcess
from .util import alloc_port, poll


class _SilentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(65536):
            pass


@pytest.fixture(scope="module")
def silent_port():
    """A target that accepts connections and never answers, which holds a
    session open without a real desktop."""
    server = socketserver.ThreadingTCPServer(("127.0.0.1", alloc_port()), _SilentHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def _create_target(api, role, options):
    target = api.create_target(
        sdk.TargetDataRequest(
            name=f"desktop-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(options),
        )
    )
    api.add_target_role(target.id, role.id)
    return target


def _create_rdp_target(api, role, port):
    return _create_target(
        api,
        role,
        sdk.TargetOptionsTargetRdpOptions(
            kind="Rdp",
            compression=sdk.RdpTargetCompression.REMOTEFX,
            tls_security=sdk.RdpTlsSecurity.TLS12,
            host="127.0.0.1",
            port=port,
            username="user",
            auth=sdk.RdpTargetAuth(
                sdk.RdpTargetAuthRdpTargetPasswordAuth(kind="Password", password="123")
            ),
            verify_tls=False,
            interactive_logon=False,
        ),
    )


def _create_vnc_target(api, role, port):
    return _create_target(
        api,
        role,
        sdk.TargetOptionsTargetVncOptions(
            kind="Vnc",
            host="127.0.0.1",
            port=port,
            auth=sdk.VncTargetAuth(sdk.VncTargetAuthVncTargetNoneAuth(kind="None")),
        ),
    )


class _Browser:
    def __init__(self, wg):
        self.api = f"https://localhost:{wg.http_port}/@warpgate/api"
        self.http = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.http.close()

    async def login(self, user):
        response = await self.http.post(
            f"{self.api}/auth/login", json={"username": user.username, "password": "123"}
        )
        assert response.status // 100 == 2

    async def counts(self):
        response = await self.http.get(f"{self.api}/targets")
        assert response.status == 200
        return {t["id"]: t.get("active_session_count") for t in await response.json()}

    async def open_session(self, target):
        response = await self.http.post(
            f"{self.api}/web-desktop/sessions", json={"target_id": target.id}
        )
        assert response.status == 201, await response.text()
        return (await response.json())["session_id"]

    async def watch(self):
        return await self.http.ws_connect(f"{self.api}/targets/changes")


async def _next_change(ws):
    message = await ws.receive(timeout=10)
    assert message.type is aiohttp.WSMsgType.TEXT
    assert message.data == ""


async def _assert_no_change(ws):
    with pytest.raises(asyncio.TimeoutError):
        await ws.receive(timeout=2)


class Test:
    @pytest.mark.asyncio
    async def test_counts_follow_sessions(
        self, shared_wg: WarpgateProcess, admin_client, silent_port
    ):
        user, role = create_password_user(admin_client)
        target = _create_rdp_target(admin_client, role, silent_port)
        idle = _create_rdp_target(admin_client, role, silent_port)
        vnc = _create_vnc_target(admin_client, role, silent_port)

        async with _Browser(shared_wg) as browser:
            await browser.login(user)
            assert await browser.counts() == {target.id: 0, idle.id: 0, vnc.id: None}

            ws = await browser.watch()
            first = await browser.open_session(target)
            await _next_change(ws)
            assert await browser.counts() == {target.id: 1, idle.id: 0, vnc.id: None}

            second = await browser.open_session(target)
            await _next_change(ws)
            assert await browser.counts() == {target.id: 2, idle.id: 0, vnc.id: None}

            for session_id, remaining in [(first, 1), (second, 0)]:
                admin_client.close_session(session_id)
                await _next_change(ws)
                assert (await browser.counts())[target.id] == remaining

            vnc_session = await browser.open_session(vnc)
            await _assert_no_change(ws)
            assert await browser.counts() == {target.id: 0, idle.id: 0, vnc.id: None}
            admin_client.close_session(vnc_session)

    @pytest.mark.asyncio
    async def test_failed_connection_is_not_counted(
        self, shared_wg: WarpgateProcess, admin_client
    ):
        user, role = create_password_user(admin_client)
        target = _create_rdp_target(admin_client, role, alloc_port())

        async with _Browser(shared_wg) as browser:
            await browser.login(user)
            session_id = await browser.open_session(target)
            assert poll(lambda: admin_client.get_session(session_id).ended)
            assert await browser.counts() == {target.id: 0}

    @pytest.mark.asyncio
    async def test_other_targets_stay_hidden(
        self, shared_wg: WarpgateProcess, admin_client, silent_port
    ):
        user, role = create_password_user(admin_client)
        other_user, other_role = create_password_user(admin_client)
        target = _create_rdp_target(admin_client, role, silent_port)
        admin_client.add_target_role(target.id, other_role.id)
        hidden = _create_rdp_target(admin_client, other_role, silent_port)

        async with _Browser(shared_wg) as browser, _Browser(shared_wg) as other_browser:
            await browser.login(user)
            await other_browser.login(other_user)
            ws = await browser.watch()

            hidden_session = await other_browser.open_session(hidden)
            await _assert_no_change(ws)
            assert await browser.counts() == {target.id: 0}
            assert await other_browser.counts() == {target.id: 0, hidden.id: 1}

            ws = await browser.watch()
            session = await other_browser.open_session(target)
            await _next_change(ws)
            assert await browser.counts() == {target.id: 1}

            admin_client.close_session(session)
            admin_client.close_session(hidden_session)

    @pytest.mark.asyncio
    async def test_change_stream_needs_a_login(self, shared_wg: WarpgateProcess):
        async with _Browser(shared_wg) as browser:
            with pytest.raises(aiohttp.WSServerHandshakeError) as error:
                await browser.watch()
            assert error.value.status == 401
