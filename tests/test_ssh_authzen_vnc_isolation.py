"""SSH AuthZEN must not guard browser VNC sessions.

This is protocol-isolation coverage, not AuthZEN protection for VNC.  The PDP
deliberately denies every decision: the VNC browser path must bypass it and
still relay a real backend framebuffer.
"""

import asyncio
import json
import time
from uuid import uuid4

import aiohttp
import pytest

from .api_client import admin_client, sdk
from .conftest import VNC_BACKEND_SIZE, ProcessManager
from .test_ssh_authzen import _authzen_env, _mock_pdp
from .util import wait_port


@pytest.mark.asyncio
async def test_ssh_authzen_does_not_guard_browser_vnc(
    processes: ProcessManager,
    timeout,
):
    vnc_backend_port = processes.start_vnc_server()
    wait_port(vnc_backend_port)

    with _mock_pdp() as (pdp, pdp_port):
        # If the SSH-only guard is accidentally applied to VNC, this denial makes
        # the browser session fail and the unexpected request is visible below.
        pdp.decision = False
        wg = processes.start_wg(env=_authzen_env(pdp_port))
        wait_port(wg.http_port, for_process=wg.process, recv=False)

        url = f"https://localhost:{wg.http_port}"
        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            target = api.create_target(
                sdk.TargetDataRequest(
                    name=f"vnc-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(
                        sdk.TargetOptionsTargetVncOptions(
                            kind="Vnc",
                            host="localhost",
                            port=vnc_backend_port,
                            auth=sdk.VncTargetAuth(
                                sdk.VncTargetAuthVncTargetPasswordAuth(
                                    kind="Password", password="123"
                                )
                            ),
                        )
                    ),
                )
            )
            api.add_target_role(target.id, role.id)

        headers = {"Host": f"localhost:{wg.http_port}"}
        session = aiohttp.ClientSession()
        session_id = None
        try:
            login = await session.post(
                f"{url}/@warpgate/api/auth/login",
                json={"username": user.username, "password": "123"},
                headers=headers,
                ssl=False,
            )
            assert login.status // 100 == 2, f"login failed: {login.status}"

            created = await session.post(
                f"{url}/@warpgate/api/web-desktop/sessions",
                json={"target_id": str(target.id)},
                headers=headers,
                ssl=False,
            )
            assert created.status == 201, (
                f"session create failed: {created.status} {await created.text()}"
            )
            session_id = (await created.json())["session_id"]

            ws = await session.ws_connect(
                url.replace("https:", "wss:")
                + f"/@warpgate/api/web-desktop/sessions/{session_id}/stream",
                headers=headers,
                ssl=False,
            )

            got_backend_resize = False
            got_frame = False
            messages = []
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and not (
                got_backend_resize and got_frame
            ):
                try:
                    msg = await ws.receive(timeout=deadline - time.monotonic())
                except asyncio.TimeoutError:
                    break
                if msg.type == aiohttp.WSMsgType.BINARY:
                    # Pixel messages use a nine-byte kind/rectangle header.
                    got_frame = len(msg.data) > 9
                elif msg.type == aiohttp.WSMsgType.TEXT:
                    parsed = json.loads(msg.data)
                    messages.append(parsed)
                    if parsed.get("type") == "resize":
                        got_backend_resize = (
                            parsed.get("width"),
                            parsed.get("height"),
                        ) == VNC_BACKEND_SIZE
                    if (
                        parsed.get("type") == "state"
                        and parsed.get("phase") == "closed"
                    ):
                        break
                else:
                    break

            assert got_backend_resize, (
                "browser VNC did not reach the configured backend geometry; "
                f"server messages: {messages}"
            )
            assert got_frame, (
                "browser VNC received no framebuffer pixels; "
                f"server messages: {messages}"
            )
        finally:
            if session_id is not None:
                await session.delete(
                    f"{url}/@warpgate/api/web-desktop/sessions/{session_id}",
                    headers=headers,
                    ssl=False,
                )
            await session.close()

        assert pdp.requests == [], (
            "VNC is not AuthZEN-protected: only SSH may call the configured PDP, "
            f"but VNC sent {pdp.requests!r}"
        )
