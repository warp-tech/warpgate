from datetime import datetime, timedelta, timezone

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_api import _create_user_with_role
from .util import wait_port


def test_user_api_tokens_can_be_disabled_and_reenabled(processes: ProcessManager):
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = f"https://localhost:{wg.http_port}"
    api_url = f"{url}/@warpgate/api"
    tokens_url = f"{api_url}/profile/api-tokens"

    with admin_client(url) as admin:
        assert admin.get_parameters().allow_user_api_tokens is True
        user = _create_user_with_role(admin, None)

        with requests.Session() as web, requests.Session() as by_token:
            web.verify = False
            by_token.verify = False
            login = web.post(
                f"{api_url}/auth/login",
                json={"username": user.username, "password": "123"},
            )
            login.raise_for_status()

            info = web.get(f"{api_url}/info")
            assert info.status_code == 200
            assert info.json()["allow_user_api_tokens"] is True

            expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            created = web.post(
                tokens_url, json={"label": "original", "expiry": expiry}
            )
            assert created.status_code == 201
            original = created.json()["token"]
            by_token.headers["X-Warpgate-Token"] = created.json()["secret"]
            assert not by_token.cookies
            assert by_token.get(tokens_url).status_code == 200

            admin.update_parameters(sdk.ParameterUpdate(allow_user_api_tokens=False))
            assert admin.get_parameters().allow_user_api_tokens is False
            # The independent admin token remains usable while user tokens are off.
            admin.get_roles()
            info = web.get(f"{api_url}/info")
            assert info.status_code == 200
            assert info.json()["allow_user_api_tokens"] is False
            assert by_token.get(tokens_url).status_code == 401

            before = web.get(tokens_url)
            assert before.status_code == 200
            assert before.json() == [original]
            denied = web.post(
                tokens_url, json={"label": "denied", "expiry": expiry}
            )
            assert denied.status_code == 403
            after = web.get(tokens_url)
            assert after.status_code == 200
            assert after.json() == before.json()

            admin.update_parameters(sdk.ParameterUpdate(allow_user_api_tokens=True))
            assert admin.get_parameters().allow_user_api_tokens is True
            info = web.get(f"{api_url}/info")
            assert info.status_code == 200
            assert info.json()["allow_user_api_tokens"] is True
            assert by_token.get(tokens_url).status_code == 200
            recreated = web.post(
                tokens_url, json={"label": "reenabled", "expiry": expiry}
            )
            assert recreated.status_code == 201
