<script lang="ts">
    import { api, type SecretBackend } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import EmptyState from 'common/EmptyState.svelte'
    import ItemList, { type PaginatedResponse } from 'common/ItemList.svelte'
    import { link } from 'common/link'
    import { from, map, type Observable } from 'rxjs'
    import { backendTypeLabel } from './common'
    import SecretBackendHealth from './SecretBackendHealth.svelte'

    function load(): Observable<PaginatedResponse<SecretBackend>> {
        return from(api.getSecretBackends()).pipe(
            map(items => ({ items, offset: 0, total: items.length })),
        )
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>secret backends</h1>
        <a
            class={[
                'btn btn-primary ms-auto',
                { disabled: !$adminPermissions.configEdit },
            ]}
            href="/config/secret-backends/create"
            {@attach link}
        >
            Add a secret backend
        </a>
    </div>

    <PermissionGate
        perm="configEdit"
        message="You have no permission to manage secret backends."
    >
        <ItemList {load}>
            {#snippet item(backend)}
                <a
                    class="list-group-item list-group-item-action d-block"
                    href="/config/secret-backends/{backend.id}"
                    {@attach link}
                >
                    <strong>{backend.name}</strong>
                    <small class="d-block text-muted">
                        {backendTypeLabel(backend.backendType)}
                        ·
                        {backend.address}
                    </small>
                    <SecretBackendHealth {backend} />
                </a>
            {/snippet}
            {#snippet empty()}
                <EmptyState
                    title="None yet"
                    hint="Secret backends let you reference passwords and private keys from HashiCorp Vault, OpenBao or Azure Key Vault"
                />
            {/snippet}
        </ItemList>
    </PermissionGate>
</div>
