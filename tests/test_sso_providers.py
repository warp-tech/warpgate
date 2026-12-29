import requests
import pytest
from uuid import uuid4

from .api_client import admin_client, sdk, sso_provider_id
from .conftest import ProcessManager
from .test_http_user_auth_oidc import (
    _complete_oidc_login,
    _do_oidc_login,
    _make_sso_provider_config,
)
from .util import alloc_port, wait_port

TOKEN = {"X-Warpgate-Token": "token-value"}

EC_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoRiw8F6Lc7ZhPE9B
97iQ6i3KPUFCRrtacUkEHXZdcMmhRANCAARlTaIKVUQKH7RX+x+oofF/pfYPPWXB
Y5NZPpvnzZitclw6PKUXVSbw4yGGsEiwqbcB1ViXlCIkmy67v6F8ktyd
-----END PRIVATE KEY-----
"""


def _provider(name, provider, **settings):
    return {
        "name": name,
        "provider": provider,
        "return_url_domain": "external_host",
        "return_url_prefix": "@",
        "bootstrap_claim": "email",
        **settings,
    }


def _custom(issuer="https://idp.invalid", **settings):
    return {
        "type": "custom",
        "client_id": "warpgate",
        "client_secret": "secret",
        "issuer_url": issuer,
        "scopes": ["email"],
        **settings,
    }


class Api:
    def __init__(self, wg_url):
        self.base = f"{wg_url}/@warpgate/admin/api"

    def call(self, method, path, body=None):
        return requests.request(
            method, f"{self.base}{path}", json=body, headers=TOKEN, verify=False
        )

    def create(self, body, skip=True):
        return self.call(
            "POST", "/sso-providers", {**body, "skip_verification": skip}
        )

    def update(self, id, body, skip=True):
        return self.call(
            "PUT", f"/sso-providers/{id}", {**body, "skip_verification": skip}
        )


@pytest.fixture(scope="module")
def wg_url(processes: ProcessManager):
    wg = processes.start_wg(config_patch={"external_host": "127.0.0.1"})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return f"https://127.0.0.1:{wg.http_port}"


class TestSsoProviderApi:
    def test_names(self, wg_url):
        api = Api(wg_url)
        assert api.create(_provider("has space", _custom())).status_code == 400

        name = f"idp-{uuid4()}"
        created = api.create(_provider(name, _custom()))
        assert created.status_code == 201, created.text
        assert api.create(_provider(name, _custom())).status_code == 409

        renamed = api.update(created.json()["id"], _provider("other", _custom()))
        assert renamed.status_code == 400, renamed.text
        assert "renamed" in renamed.text

    def test_each_kind_round_trips(self, wg_url):
        api = Api(wg_url)
        kinds = {
            "google": {
                "client_id": "id",
                "client_secret": "secret",
                "service_account_email": "sa@example.com",
                "admin_email": "admin@example.com",
                "service_account_key": "pem",
            },
            "azure": {
                "client_id": "id",
                "client_secret": "secret",
                "tenant": "contoso.example",
                "roles_claim": "groups",
            },
            "apple": {
                "client_id": "id",
                "client_secret": EC_KEY,
                "key_id": "KEY",
                "team_id": "TEAM",
            },
        }
        for kind, settings in kinds.items():
            mappings = {} if kind == "apple" else {"role_mappings": {"g": ["warpgate:admin"]}}
            created = api.create(
                _provider(f"{kind}-{uuid4()}", {"type": kind, **settings}, **mappings)
            )
            assert created.status_code == 201, created.text
            assert created.json()["role_mappings"] == mappings.get("role_mappings")
            provider = created.json()["provider"]
            assert provider["client_secret"] == ""
            for field, value in settings.items():
                if field not in ("client_secret", "service_account_key"):
                    assert provider[field] == value, field

        google = api.call("GET", "/sso-providers").json()
        google = next(p for p in google if p["provider"]["type"] == "google")
        assert google["service_account_key_set"]
        assert google["provider"]["service_account_key"] == ""

        # A blank key keeps the stored one; dropping the lookup drops the key
        kept = api.update(google["id"], google)
        assert kept.status_code == 200, kept.text
        assert kept.json()["service_account_key_set"]
        for field in ("service_account_email", "admin_email", "service_account_key"):
            google["provider"][field] = None
        dropped = api.update(google["id"], google)
        assert dropped.status_code == 200, dropped.text
        assert not dropped.json()["service_account_key_set"]

    def test_a_half_configured_directory_lookup_is_refused(self, wg_url):
        response = Api(wg_url).create(
            _provider(
                f"google-{uuid4()}",
                {
                    "type": "google",
                    "client_id": "id",
                    "client_secret": "secret",
                    "service_account_email": "sa@example.com",
                    "service_account_key": "pem",
                },
            )
        )
        assert response.status_code == 400, response.text
        assert "admin e-mail" in response.text

    def test_apple_takes_no_role_mappings(self, wg_url):
        response = Api(wg_url).create(
            _provider(
                f"apple-{uuid4()}",
                {
                    "type": "apple",
                    "client_id": "id",
                    "client_secret": EC_KEY,
                    "key_id": "KEY",
                    "team_id": "TEAM",
                },
                role_mappings={"g": ["warpgate:admin"]},
            )
        )
        assert response.status_code == 400, response.text
        assert "Apple" in response.text

    def test_unknown_roles_are_named(self, wg_url):
        api = Api(wg_url)
        body = _provider(
            f"idp-{uuid4()}",
            _custom(),
            admin_role_mappings={"g": ["no-such-role", "WARPGATE:ADMIN"]},
        )
        refused = api.create(body, skip=False)
        assert refused.status_code == 400, refused.text
        assert "no-such-role" in refused.text
        assert "WARPGATE:ADMIN" not in refused.text
        assert api.create(body, skip=True).status_code == 201

    def test_urls_follow_the_settings(self, wg_url):
        api = Api(wg_url)
        urls = api.call(
            "POST",
            "/sso-providers/preview-urls",
            _provider("corp", _custom(), return_url_prefix="_"),
        ).json()
        assert urls["return_url"].endswith("/_warpgate/api/sso/return")
        assert urls["backchannel_logout_url"].endswith(
            "/@warpgate/api/sso/providers/corp/backchannel-logout"
        )

        unknown = api.call(
            "POST",
            "/sso-providers/preview-urls",
            _provider("corp", _custom(), return_domain_whitelist=["other.example"]),
        ).json()
        assert unknown["return_url"] is None
        assert unknown["url_error"]

    def test_a_disabled_provider_accepts_no_logins(self, wg_url):
        api = Api(wg_url)
        name = f"idp-{uuid4()}"
        assert api.create(_provider(name, _custom(), enabled=False)).status_code == 201

        offered = requests.get(f"{wg_url}/@warpgate/api/sso/providers", verify=False)
        assert name not in [p["name"] for p in offered.json()]
        start = requests.get(
            f"{wg_url}/@warpgate/api/sso/providers/{name}/start", verify=False
        )
        assert start.status_code == 404

    def test_credentials_naming_a_provider_are_counted(self, wg_url):
        name = f"idp-{uuid4()}"
        created = Api(wg_url).create(_provider(name, _custom())).json()
        assert created["credential_count"] == 0
        with admin_client(wg_url) as sdk_api:
            user = sdk_api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            sdk_api.create_sso_credential(
                user.id, sdk.NewSsoCredential(
                    bootstrap_value="a@example.com", provider_id=created["id"]
                ),
            )
        fetched = Api(wg_url).call("GET", f"/sso-providers/{created['id']}").json()
        assert fetched["credential_count"] == 1


def test_the_last_way_to_log_in_cannot_be_removed(processes: ProcessManager):
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wg_url = f"https://127.0.0.1:{wg.http_port}"
    api = Api(wg_url)
    disable_passwords = {"password_login_mode": "Disabled"}

    spare = api.create(_provider("spare", _custom(), enabled=False)).json()
    assert api.call("PUT", "/parameters", disable_passwords).status_code == 400
    only = api.create(_provider("only", _custom())).json()
    with admin_client(wg_url) as sdk_api:
        sdk_api.update_parameters(
            sdk.ParameterUpdate(password_login_mode=sdk.PasswordLoginMode.DISABLED)
        )

    assert api.call("DELETE", f"/sso-providers/{only['id']}").status_code == 409
    disabled = api.update(only["id"], {**only, "enabled": False})
    assert disabled.status_code == 400, disabled.text
    assert api.call("DELETE", f"/sso-providers/{spare['id']}").status_code == 204

    another = api.create(_provider("another", _custom()))
    assert another.status_code == 201
    assert api.call("DELETE", f"/sso-providers/{only['id']}").status_code == 204


def _start_with_oidc(processes, **start_wg):
    wg_http_port = alloc_port()
    oidc_port = processes.start_oidc_server(wg_http_port)
    wg = processes.start_wg(
        http_port=wg_http_port,
        config_patch={
            "sso_providers": [_make_sso_provider_config(oidc_port)],
            "external_host": "127.0.0.1",
        },
        **start_wg,
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return f"https://127.0.0.1:{wg.http_port}", oidc_port


def _add_sso_user(wg_url):
    with admin_client(wg_url) as api:
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_sso_credential(
            user.id,
            sdk.NewSsoCredential(bootstrap_value="sam.tailor@gmail.com", provider_id=sso_provider_id(api)),
        )
        return user


def test_providers_in_the_config_file_are_imported_on_upgrade(
    processes: ProcessManager,
):
    wg_url, oidc_port = _start_with_oidc(processes, import_sso_from_config=True)

    [imported] = Api(wg_url).call("GET", "/sso-providers").json()
    assert imported["name"] == "test-oidc"
    assert imported["enabled"]
    assert imported["provider"]["client_secret"] == ""

    _add_sso_user(wg_url)
    _, response = _do_oidc_login(wg_url, oidc_port)
    assert response.status_code in (302, 307), response.text[:500]


def test_credentials_take_the_fields_of_the_older_api(processes: ProcessManager):
    wg_url, oidc_port = _start_with_oidc(processes)
    api = Api(wg_url)
    with admin_client(wg_url) as sdk_api:
        user = sdk_api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
    path = f"/users/{user.id}/credentials/sso"

    by_name = api.call(
        "POST", path, {"provider": "test-oidc", "email": "sam.tailor@gmail.com"}
    )
    assert by_name.status_code == 201, by_name.text
    created = by_name.json()
    assert created["provider"] == created["provider_name"] == "test-oidc"
    assert created["email"] == created["bootstrap_value"] == "sam.tailor@gmail.com"
    assert api.call("POST", path, {"provider": "gone", "email": "a@b.example"}).status_code == 400

    # A request without a provider uses the only one. An update keeps the
    # credential's provider
    assert api.call("POST", path, {"email": "other@example.com"}).status_code == 201
    updated = api.call("PUT", f"{path}/{created['id']}", {"email": "sam.tailor@gmail.com"})
    assert updated.status_code == 200, updated.text
    assert updated.json()["provider_id"] == created["provider_id"]

    _, response = _do_oidc_login(wg_url, oidc_port)
    assert response.status_code in (302, 307), response.text[:500]

    # An omitted bootstrap claim is `email`, as in the config file
    [provider] = api.call("GET", "/sso-providers").json()
    config = api.call("GET", f"/sso-providers/{provider['id']}").json()
    config.pop("bootstrap_claim", None)
    assert api.update(provider["id"], config).json()["bootstrap_claim"] == "email"
    config["bootstrap_claim"] = None
    assert api.update(provider["id"], config).json().get("bootstrap_claim") is None


def test_bindings_are_counted_and_reset(processes: ProcessManager):
    wg_url, oidc_port = _start_with_oidc(processes)
    user = _add_sso_user(wg_url)
    api = Api(wg_url)

    def provider():
        [provider] = api.call("GET", "/sso-providers").json()
        return provider

    def subject():
        with admin_client(wg_url) as sdk_api:
            [credential] = sdk_api.get_sso_credentials(user.id)
            return credential.subject

    assert provider()["bootstrap_claim"] == "email"
    assert provider()["pending_credential_count"] == 1

    _, response = _do_oidc_login(wg_url, oidc_port)
    assert "login_error" not in response.headers.get("Location", "")
    assert subject() == "1"
    assert provider()["pending_credential_count"] == 0

    reset = api.call("POST", f"/sso-providers/{provider()['id']}/reset-bindings")
    assert reset.status_code == 200, reset.text
    assert reset.json() == {"credentials": 1, "ambiguous": 0}
    assert subject() is None
    assert provider()["pending_credential_count"] == 1

    # Deleting the provider deletes its credentials
    assert api.call("DELETE", f"/sso-providers/{provider()['id']}").status_code == 204
    with admin_client(wg_url) as sdk_api:
        assert sdk_api.get_sso_credentials(user.id) == []


def test_the_discovery_check_reports_what_the_provider_offers(
    processes: ProcessManager,
):
    wg_url, oidc_port = _start_with_oidc(processes)
    api = Api(wg_url)

    found = api.call(
        "POST",
        "/sso-providers/test",
        _provider("x", _custom(f"http://localhost:{oidc_port}", client_secret="")),
    ).json()
    assert found["error"] is None
    assert "openid" in found["scopes_supported"]

    missing = api.call(
        "POST",
        "/sso-providers/test",
        _provider("x", _custom(f"http://localhost:{alloc_port()}")),
    ).json()
    assert missing["error"]


def test_a_test_login_reports_and_changes_nothing(processes: ProcessManager):
    wg_url, oidc_port = _start_with_oidc(processes)
    user = _add_sso_user(wg_url)
    start_url = f"{wg_url}/@warpgate/api/sso/providers/test-oidc/start"
    next_url = "/@warpgate/admin#/config/sso-providers/x"

    session = requests.Session()
    session.verify = False
    refused = session.get(start_url, params={"test": "true"})
    assert refused.status_code == 403

    started = session.get(
        start_url, params={"test": "true", "next": next_url}, headers=TOKEN
    )
    assert started.status_code == 200, started.text
    _, return_url = _complete_oidc_login(session, oidc_port, started.json()["url"])
    returned = session.get(return_url, allow_redirects=False)
    assert returned.status_code in (302, 307), returned.text[:500]
    assert returned.headers["Location"].endswith(next_url)

    # The session that ran the test is not logged in
    assert session.get(f"{wg_url}/@warpgate/api/info").json().get("username") is None

    result_url = f"{wg_url}/@warpgate/api/sso/test-result"
    result = session.get(result_url, headers=TOKEN)
    assert result.status_code == 200, result.text
    result = result.json()
    assert result["error"] is None
    assert result["provider"] == "test-oidc"
    assert result["email"] == "sam.tailor@gmail.com"
    assert result["matched_user"] == user.username
    assert not result["would_create_user"]
    assert result["bootstrap_value"] == "sam.tailor@gmail.com"
    assert result["would_bind_credential"]
    assert result["id_token_claims"]["sub"] == result["subject"]

    assert session.get(result_url, headers=TOKEN).status_code == 404
