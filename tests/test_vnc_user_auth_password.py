from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .conftest import VNC_BACKEND_SIZE, ProcessManager, WarpgateProcess
from .util import wait_port
from .vnc_client import VncClient, VncError

KEYSYM_RETURN = 0xFF0D


def _provision(api, vnc_port):
    role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
    user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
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
                    port=vnc_port,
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
    return user, target


class Test:
    def test_password(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        vnc_port = processes.start_vnc_server()
        wait_port(vnc_port)
        wait_port(shared_wg.vnc_port)

        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            user, target = _provision(api, vnc_port)

        client = VncClient(
            "localhost",
            shared_wg.vnc_port,
            f"{user.username}:{target.name}",
            "123",
            timeout=timeout,
        )
        try:
            client.connect()
            # A successful login relays through to the backend, resizing the viewer.
            assert client.wait_for_resize() == VNC_BACKEND_SIZE
        finally:
            client.close()

    def test_empty_password_is_rejected_by_default(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        vnc_port = processes.start_vnc_server()
        wait_port(shared_wg.vnc_port)

        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            user, target = _provision(api, vnc_port)

        client = VncClient(
            "localhost",
            shared_wg.vnc_port,
            f"{user.username}:{target.name}",
            "",
            timeout=timeout,
        )
        try:
            with pytest.raises(VncError):
                client.connect()
        finally:
            client.close()

    def test_empty_password_is_collected_on_the_hold_screen(
        self,
        processes: ProcessManager,
        timeout,
    ):
        vnc_port = processes.start_vnc_server()
        wg = processes.start_wg()
        wait_port(vnc_port)
        wait_port(wg.http_port, recv=False)
        wait_port(wg.vnc_port)

        with admin_client(f"https://localhost:{wg.http_port}") as api:
            api.update_parameters(sdk.ParameterUpdate(desktop_password_prompt_enabled=True))
            user, target = _provision(api, vnc_port)

        client = VncClient(
            "localhost",
            wg.vnc_port,
            f"{user.username}:{target.name}",
            "",
            timeout=timeout,
        )
        try:
            client.connect()
            client.type_text("123")
            client.send_key(KEYSYM_RETURN, True)
            client.send_key(KEYSYM_RETURN, False)
            assert client.wait_for_resize() == VNC_BACKEND_SIZE
        finally:
            client.close()

    def test_wrong_password_rejected(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        vnc_port = processes.start_vnc_server()
        wait_port(shared_wg.vnc_port)

        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            user, target = _provision(api, vnc_port)

        client = VncClient(
            "localhost",
            shared_wg.vnc_port,
            f"{user.username}:{target.name}",
            "wrong",
            timeout=timeout,
        )
        try:
            with pytest.raises(VncError):
                client.connect()
        finally:
            client.close()
