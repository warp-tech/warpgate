import json
import os
import subprocess
import uuid
from datetime import datetime, timedelta, timezone

import aiohttp
import pytest

from .api_client import admin_client, sdk


async def _issue_user_token(url, user, label):
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=30)
    ) as session:
        async with session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user.username, "password": "123"},
            ssl=False,
        ) as response:
            response.raise_for_status()
        async with session.post(
            f"{url}/@warpgate/api/profile/api-tokens",
            json={
                "label": label,
                "expiry": (
                    datetime.now(timezone.utc) + timedelta(days=1)
                ).isoformat(),
            },
            ssl=False,
        ) as response:
            response.raise_for_status()
            return (await response.json())["secret"]


def _configure_rbac(k3s, namespace, group, suffix):
    service_account = f"impersonator-{suffix}"
    cluster_role = f"impersonate-{suffix}"
    pod_name = f"visible-pod-{suffix}"
    rbac_api = "rbac.authorization.k8s.io"
    objects = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": namespace},
        },
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": service_account, "namespace": namespace},
        },
        {
            "apiVersion": f"{rbac_api}/v1",
            "kind": "ClusterRole",
            "metadata": {"name": cluster_role},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["users", "groups"],
                    "verbs": ["impersonate"],
                }
            ],
        },
        {
            "apiVersion": f"{rbac_api}/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": f"impersonator-binding-{suffix}"},
            "roleRef": {
                "apiGroup": rbac_api,
                "kind": "ClusterRole",
                "name": cluster_role,
            },
            "subjects": [
                {
                    "kind": "ServiceAccount",
                    "name": service_account,
                    "namespace": namespace,
                }
            ],
        },
        {
            "apiVersion": f"{rbac_api}/v1",
            "kind": "Role",
            "metadata": {"name": f"pod-reader-{suffix}", "namespace": namespace},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}
            ],
        },
        {
            "apiVersion": f"{rbac_api}/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"pod-reader-binding-{suffix}", "namespace": namespace},
            "roleRef": {
                "apiGroup": rbac_api,
                "kind": "Role",
                "name": f"pod-reader-{suffix}",
            },
            "subjects": [{"kind": "Group", "name": group, "apiGroup": rbac_api}],
        },
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": pod_name, "namespace": namespace},
            "spec": {
                "containers": [
                    {"name": "pause", "image": "registry.k8s.io/pause:3.10"}
                ]
            },
        },
    ]
    # Only the Pod API object matters. Image pulls and readiness are irrelevant
    k3s.kubectl(
        ["--request-timeout=15s", "apply", "-f", "-"],
        input=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}).encode(),
    )
    token = k3s.kubectl(
        [
            "--request-timeout=15s",
            "create",
            "token",
            service_account,
            "--namespace",
            namespace,
        ]
    ).stdout.decode().strip()
    assert token, "The dedicated impersonation ServiceAccount must have a token"
    return token, pod_name


def _get_pods(server, namespace, token, *extra_args):
    return subprocess.run(
        [
            "kubectl",
            f"--kubeconfig={os.devnull}",
            "--request-timeout=10s",
            "--server",
            server,
            "--insecure-skip-tls-verify=true",
            "--token",
            token,
            "--namespace",
            namespace,
            *extra_args,
            "get",
            "pods",
            "--output=json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=45,
        check=False,
    )


def _assert_pods_forbidden(result, username, namespace):
    diagnostic = result.stderr.decode(errors="replace")
    assert result.returncode != 0, f"Unexpected access to pods: {result.stdout!r}"
    assert "Error from server (Forbidden)" in diagnostic, diagnostic
    # A failure to impersonate as the ServiceAccount must not pass this check
    assert f'User "{username}"' in diagnostic, diagnostic
    assert 'cannot list resource "pods"' in diagnostic, diagnostic
    assert f'namespace "{namespace}"' in diagnostic, diagnostic


@pytest.mark.asyncio
async def test_kubernetes_impersonation_groups(processes, shared_wg):
    suffix = uuid.uuid4().hex
    namespace = f"impersonation-{suffix}"
    # The cluster binds a role that has no access to the target in Warpgate.
    # Only user A holds it
    readers_name = f"pod-readers-{suffix}"
    k3s = processes.shared_k3s()
    upstream_token, pod_name = _configure_rbac(k3s, namespace, readers_name, suffix)
    url = f"https://localhost:{shared_wg.http_port}"
    target_name = f"k8s-groups-{suffix}"

    with admin_client(url) as api:
        role_a = api.create_role(sdk.RoleDataRequest(name=f"k8s-a-{suffix}"))
        role_b = api.create_role(sdk.RoleDataRequest(name=f"k8s-b-{suffix}"))
        readers = api.create_role(sdk.RoleDataRequest(name=readers_name))
        users = []
        for label, role in [("a", role_a), ("b", role_b)]:
            user = api.create_user(
                sdk.CreateUserRequest(username=f"k8s-user-{label}-{suffix}")
            )
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            users.append(user)
        api.add_user_role(users[0].id, readers.id)

        target = api.create_target(
            sdk.TargetDataRequest(
                name=target_name,
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetKubernetesOptions(
                        kind="Kubernetes",
                        cluster_url=f"https://127.0.0.1:{k3s.port}",
                        tls=sdk.Tls(mode=sdk.TlsMode.PREFERRED, verify=False),
                        # The SDK enum takes the API value, not the config spelling
                        impersonation=sdk.KubernetesImpersonation(
                            "WarpgateUsernameAndRoles"
                        ),
                        auth=sdk.KubernetesTargetAuth(
                            sdk.KubernetesTargetAuthKubernetesTargetTokenAuth(
                                kind="Token", token=upstream_token
                            )
                        ),
                    )
                ),
            )
        )
        for role in [role_a, role_b]:
            api.add_target_role(target.id, role.id)

    user_a, user_b = users
    token_a = await _issue_user_token(url, user_a, f"kubectl-a-{suffix}")
    token_b = await _issue_user_token(url, user_b, f"kubectl-b-{suffix}")
    server = f"https://127.0.0.1:{shared_wg.kubernetes_port}/{target_name}"

    allowed = _get_pods(server, namespace, token_a)
    assert allowed.returncode == 0, allowed.stderr.decode(errors="replace")
    pods = json.loads(allowed.stdout)
    assert pod_name in {pod["metadata"]["name"] for pod in pods["items"]}, pods

    denied = _get_pods(server, namespace, token_b)
    _assert_pods_forbidden(denied, user_b.username, namespace)

    # kubectl requires --as together with --as-group to send these headers
    spoofed = _get_pods(
        server,
        namespace,
        token_b,
        f"--as={user_b.username}",
        "--as-group=system:masters",
    )
    _assert_pods_forbidden(spoofed, user_b.username, namespace)
