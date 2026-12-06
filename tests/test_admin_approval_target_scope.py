"""Admin-role target restrictions apply to real held Postgres sessions."""

import requests

from .api_client import admin_client
from .approval_util import (
    create_password_user,
    create_postgres_target,
    grant_admin_role,
    psql_held,
    wait_for_pending_approval,
)
from .conftest import ProcessManager, WarpgateProcess


def _logged_in(url, session, username, timeout):
    session.verify = False
    response = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": "123"},
        timeout=timeout,
    )
    assert response.status_code // 100 == 2, response.text


def test_admin_approval_target_scope(
    processes: ProcessManager,
    timeout,
    shared_wg: WarpgateProcess,
    shared_postgres_port,
):
    url = f"https://localhost:{shared_wg.http_port}"
    base = f"{url}/@warpgate/admin/api"
    with admin_client(url) as api:
        requester, access_role = create_password_user(api)
        target_a = create_postgres_target(
            api, access_role, shared_postgres_port, require_approval=True
        )
        target_b = create_postgres_target(
            api, access_role, shared_postgres_port, require_approval=True
        )
        scoped_user, _ = create_password_user(api)
        global_user, _ = create_password_user(api)

    scoped_role = grant_admin_role(
        url,
        scoped_user.id,
        approve_sessions=True,
        approve_sessions_limited_to_targets=True,
    )
    global_role = grant_admin_role(
        url,
        global_user.id,
        approve_sessions=True,
        approve_sessions_limited_to_targets=False,
    )
    # Configure the new endpoint directly, without depending on generated SDKs.
    with (
        requests.Session() as setup,
        admin_client(url) as api,
        requests.Session() as scoped,
        requests.Session() as global_approver,
    ):
        setup.verify = False
        setup.headers["X-Warpgate-Token"] = "token-value"
        for role, targets in (
            (scoped_role, [str(target_a.id)]),
            (global_role, []),
        ):
            response = setup.put(
                f"{base}/admin-roles/{role.id}/approval-targets",
                json=targets,
                timeout=timeout,
            )
            assert response.status_code == 200, response.text
            assert response.json() == targets

        client_a = psql_held(processes, shared_wg.postgres_port, requester, target_a)
        client_b = psql_held(processes, shared_wg.postgres_port, requester, target_b)
        approval_a = wait_for_pending_approval(api, target_a.name, requester.username)
        approval_b = wait_for_pending_approval(api, target_b.name, requester.username)
        _logged_in(url, scoped, scoped_user.username, timeout)
        _logged_in(url, global_approver, global_user.username, timeout)
        key_a = (str(approval_a.id), approval_a.target)
        key_b = (str(approval_b.id), approval_b.target)

        response = scoped.get(f"{base}/session-approvals", timeout=timeout)
        assert response.status_code == 200, response.text
        visible = {(item["id"], item["target"]) for item in response.json()}
        assert key_a in visible
        assert key_b not in visible

        # AllTargets on an allowed target must not grant access beyond the role.
        response = scoped.post(
            f"{base}/session-approvals/{approval_a.id}/approve",
            json={"scope": "AllTargets", "target": approval_a.target},
            timeout=timeout,
        )
        assert response.status_code in (403, 404), response.text
        assert key_a in {(str(a.id), a.target) for a in api.get_session_approvals()}

        for action, payload in (
            ("approve", {"scope": "Once", "target": approval_b.target}),
            ("reject", {"target": approval_b.target}),
        ):
            response = scoped.post(
                f"{base}/session-approvals/{approval_b.id}/{action}",
                json=payload,
                timeout=timeout,
            )
            assert response.status_code in (403, 404), response.text
            # The global pending list proves the real request was not resolved.
            assert key_b in {(str(a.id), a.target) for a in api.get_session_approvals()}
            assert client_b.poll() is None

        # Explicit Selected targets with no IDs grants access to no requests.
        response = setup.put(
            f"{base}/admin-roles/{scoped_role.id}/approval-targets",
            json=[],
            timeout=timeout,
        )
        assert response.status_code == 200, response.text
        assert response.json() == []
        response = scoped.get(f"{base}/session-approvals", timeout=timeout)
        assert response.status_code == 200, response.text
        assert response.json() == []
        for action, payload in (
            ("approve", {"scope": "Once", "target": approval_a.target}),
            ("reject", {"target": approval_a.target}),
        ):
            response = scoped.post(
                f"{base}/session-approvals/{approval_a.id}/{action}",
                json=payload,
                timeout=timeout,
            )
            assert response.status_code in (403, 404), response.text
            assert key_a in {(str(a.id), a.target) for a in api.get_session_approvals()}
            assert client_a.poll() is None

        response = setup.put(
            f"{base}/admin-roles/{scoped_role.id}/approval-targets",
            json=[str(target_a.id)],
            timeout=timeout,
        )
        assert response.status_code == 200, response.text
        assert response.json() == [str(target_a.id)]

        response = scoped.post(
            f"{base}/session-approvals/{approval_a.id}/approve",
            json={"scope": "Once", "target": approval_a.target},
            timeout=timeout,
        )
        assert response.status_code == 200, response.text
        output = client_a.communicate(b"SELECT 42;\n\\q\n", timeout=timeout)[0]
        assert client_a.returncode == 0
        assert b"42" in output
        assert key_b in {(str(a.id), a.target) for a in api.get_session_approvals()}
        assert client_b.poll() is None

        response = global_approver.get(f"{base}/session-approvals", timeout=timeout)
        assert response.status_code == 200, response.text
        assert key_b in {(item["id"], item["target"]) for item in response.json()}
        response = global_approver.post(
            f"{base}/session-approvals/{approval_b.id}/approve",
            json={"scope": "Once", "target": approval_b.target},
            timeout=timeout,
        )
        assert response.status_code == 200, response.text
        output = client_b.communicate(b"SELECT 43;\n\\q\n", timeout=timeout)[0]
        assert client_b.returncode == 0
        assert b"43" in output
