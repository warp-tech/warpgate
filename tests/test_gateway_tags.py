from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess
from .test_api import _ssh_target_request


def test_gateway_lists_tags_of_accessible_targets_only(shared_wg: WarpgateProcess):
    url = f"https://localhost:{shared_wg.http_port}"
    secret_key = f"secret{uuid4().hex[:8]}"
    with admin_client(url) as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        api.add_user_role(user.id, role.id)

        group = api.create_target_group(
            sdk.TargetGroupDataRequest(name=f"group-{uuid4()}")
        )
        req_a = _ssh_target_request(f"tag-a-{uuid4()}")
        req_a.tags = {"env": "prod", "pci": ""}
        req_a.group_id = group.id
        target_a = api.create_target(req_a)
        api.add_target_role(target_a.id, role.id)

        req_b = _ssh_target_request(f"tag-b-{uuid4()}")
        req_b.tags = {secret_key: "x"}
        req_b.group_id = group.id
        target_b = api.create_target(req_b)

    session = requests.Session()
    session.verify = False
    response = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": user.username, "password": "123"},
    )
    assert response.status_code // 100 == 2

    response = session.get(f"{url}/@warpgate/api/targets")
    assert response.status_code == 200
    targets = response.json()
    assert [t["name"] for t in targets] == [target_a.name]
    assert targets[0]["tags"] == {"env": "prod", "pci": ""}
    assert targets[0]["group"]["id"] == str(group.id)
    assert secret_key not in response.text
    assert target_b.name not in response.text

    # Searching must not widen what is listed or reveal other tags either
    response = session.get(f"{url}/@warpgate/api/targets", params={"search": secret_key})
    assert response.status_code == 200
    assert secret_key not in response.text
    assert response.json() == []
