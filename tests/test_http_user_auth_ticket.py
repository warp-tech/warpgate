import requests
from uuid import uuid4

from .api_client import admin_client, sdk
from .approval_util import create_password_user, create_postgres_target
from .conftest import WarpgateProcess
from .test_http_common import *  # noqa


class TestHTTPUserAuthTicket:
    def test_ticket_auth(
        self,
        echo_server_port,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            echo_target = api.create_target(sdk.TargetDataRequest(
                name=f"echo-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(sdk.TargetOptionsTargetHTTPOptions(
                    kind="Http",
                    headers={},
                    url=f"http://localhost:{echo_server_port}",
                    tls=sdk.Tls(
                        mode=sdk.TlsMode.DISABLED,
                        verify=False,
                    ),
                )),
            ))
            api.add_target_role(echo_target.id, role.id)

            other_target = api.create_target(
                sdk.TargetDataRequest(
                    name=f"other-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(
                        sdk.TargetOptionsTargetHTTPOptions(
                            kind="Http",
                            headers={},
                            url="http://badhost",
                            tls=sdk.Tls(
                                mode=sdk.TlsMode.DISABLED,
                                verify=False,
                            ),
                        )
                    ),
                )
            )
            api.add_target_role(other_target.id, role.id)
            secret = api.create_ticket(sdk.CreateTicketRequest(
                target_name=echo_target.name,
                username=user.username,
            )).secret

        # ---

        session = requests.Session()
        session.verify = False

        response = session.get(
            f"{url}/some/path?warpgate-target={echo_target.name}",
            allow_redirects=False,
        )
        assert response.status_code // 100 != 2

        def target_headers(response):
            return {k.lower(): v for k, v in response.json()["headers"]}

        # Ticket as a header
        response = session.get(
            f"{url}/some/path?warpgate-target={echo_target.name}",
            allow_redirects=False,
            headers={
                "Authorization": f"Warpgate {secret}",
            },
        )
        assert response.status_code // 100 == 2
        assert response.json()["path"] == "/some/path"
        assert "authorization" not in target_headers(response)

        # Ticket as X-Warpgate-Ticket header, next to the target's own credentials
        response = session.get(
            f"{url}/some/path?warpgate-target={echo_target.name}",
            allow_redirects=False,
            headers={
                "X-Warpgate-Ticket": secret,
                "Authorization": "Basic dXNlcjpwYXNz",
            },
        )
        assert response.status_code // 100 == 2
        assert response.json()["path"] == "/some/path"
        headers = target_headers(response)
        assert "x-warpgate-ticket" not in headers
        assert headers["authorization"] == "Basic dXNlcjpwYXNz"

        # Bad ticket
        response = session.get(
            f"{url}/some/path?warpgate-target={echo_target.name}",
            allow_redirects=False,
            headers={
                "Authorization": f"Warpgate bad{secret}",
            },
        )
        assert response.status_code // 100 != 2

        # Ticket as a GET param
        session = requests.Session()
        session.verify = False
        response = session.get(
            f"{url}/some/path?warpgate-ticket={secret}",
            allow_redirects=False,
        )
        assert response.status_code // 100 == 2
        assert response.json()["path"] == "/some/path"

        # The ticket pins the session to its target, so warpgate-target is ignored
        session = requests.Session()
        session.verify = False
        response = session.get(
            f"{url}/some/path?warpgate-ticket={secret}&warpgate-target=admin",
            allow_redirects=False,
        )
        assert response.status_code // 100 == 2

        assert response.json()["path"] == "/some/path"
        response = session.get(
            f"{url}/some/path?warpgate-ticket={secret}&warpgate-target={other_target.name}",
            allow_redirects=False,
        )
        assert response.status_code // 100 == 2
        assert response.json()["path"] == "/some/path"

    def test_non_http_ticket_opens_no_session(self, shared_wg: WarpgateProcess):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user, role = create_password_user(api)
            target = create_postgres_target(api, role, 1, require_approval=False)
            ticket = api.create_ticket(sdk.CreateTicketRequest(
                target_name=target.name, username=user.username, number_of_uses=1,
            ))

            session = requests.Session()
            session.verify = False
            response = session.get(
                f"{url}/some/path?warpgate-ticket={ticket.secret}",
                allow_redirects=False,
            )
            assert response.status_code // 100 != 2
            info = session.get(f"{url}/@warpgate/api/info").json()
            assert info["username"] is None
            assert not info["authorized_via_ticket"]
            uses_left = next(
                t.uses_left for t in api.get_tickets() if t.id == ticket.ticket.id
            )
            assert uses_left == 1

    def test_ticket_link_rotates_a_planted_session_cookie(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            target = api.create_target(sdk.TargetDataRequest(
                name=f"echo-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(sdk.TargetOptionsTargetHTTPOptions(
                    kind="Http",
                    headers={},
                    url=f"http://localhost:{echo_server_port}",
                    tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
                )),
            ))
            secret = api.create_ticket(sdk.CreateTicketRequest(
                target_name=target.name, username=user.username, number_of_uses=1,
            )).secret

        # An unauthenticated session id, planted in the victim's browser
        attacker = requests.Session()
        attacker.verify = False
        attacker.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": f"nobody-{uuid4()}", "password": "x"},
        )
        planted = attacker.cookies.get("warpgate-http-session")
        assert planted

        victim = requests.Session()
        victim.verify = False
        victim.cookies.set("warpgate-http-session", planted, domain="localhost.local")
        response = victim.get(
            f"{url}/some/path?warpgate-ticket={secret}", allow_redirects=False
        )
        assert response.status_code // 100 == 2
        assert response.cookies.get("warpgate-http-session") not in (None, planted)

        response = attacker.get(
            f"{url}/some/path?warpgate-target={target.name}", allow_redirects=False
        )
        assert response.status_code // 100 != 2

        # The single-use ticket's grant survives the rotation
        response = victim.get(f"{url}/some/path", allow_redirects=False)
        assert response.status_code // 100 == 2
