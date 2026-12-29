<script lang="ts">
    import { api, type SsoProvider } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import EmptyState from 'common/EmptyState.svelte'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import { link } from 'common/link'
    import { from, map, type Observable } from 'rxjs'
    import { ssoIssuerLabel, ssoKindLabel } from './common'

    function getProviders(
        _options: LoadOptions,
    ): Observable<PaginatedResponse<SsoProvider>> {
        return from(api.getSsoProviders()).pipe(
            map(items => ({ items, offset: 0, total: items.length })),
        )
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>SSO providers</h1>
        <a
            class={[
                'btn btn-primary ms-auto',
                { disabled: !$adminPermissions.ssoProvidersManage },
            ]}
            href="/config/sso-providers/create"
            {@attach link}
        >
            Add provider
        </a>
    </div>

    <PermissionGate
        perm="ssoProvidersManage"
        message="You have no permission to manage SSO providers."
    >
        <ItemList load={getProviders}>
            {#snippet empty()}
                <EmptyState
                    title="No SSO providers configured"
                    hint="Let users sign in through an OpenID Connect identity provider"
                />
            {/snippet}
            {#snippet item(provider)}
                <a
                    class="list-group-item list-group-item-action d-block"
                    href="/config/sso-providers/{provider.id}"
                    {@attach link}
                >
                    <strong>{provider.label ?? provider.name}</strong>
                    {#if !(provider.enabled ?? true)}
                        <small class="text-muted ms-2">Disabled</small>
                    {/if}
                    <small class="d-block text-muted">
                        {ssoKindLabel(provider.provider.type)}
                        ·
                        {ssoIssuerLabel(provider.provider)}
                    </small>
                </a>
            {/snippet}
        </ItemList>
    </PermissionGate>
</div>
