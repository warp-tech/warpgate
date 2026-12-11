<script lang="ts">
    import AuthorizationModeBanner from 'admin/lib/AuthorizationModeBanner.svelte'
    import { api, type Role } from 'admin/lib/api'
    import ManagedIcon from 'admin/lib/ManagedIcon.svelte'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import { compare as naturalCompareFactory } from 'natural-orderby'
    import { from, map, type Observable } from 'rxjs'
    import { link } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'

    function getRoles(
        options: LoadOptions,
    ): Observable<PaginatedResponse<Role>> {
        return from(
            api.getRoles({
                search: options.search,
            }),
        ).pipe(
            map(roles => {
                const sorted = roles.sort((a, b) =>
                    naturalCompareFactory()(
                        a.name.toLowerCase(),
                        b.name.toLowerCase(),
                    ),
                )

                return {
                    items: sorted,
                    offset: 0,
                    total: sorted.length,
                }
            }),
        )
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>roles</h1>
        <a
            class="btn btn-primary ms-auto"
            href="/manage/access-roles/create"
            class:disabled={!$adminPermissions.accessRolesCreate}
            use:link
        >
            Add a role
        </a>
    </div>

    <AuthorizationModeBanner />

    <ItemList load={getRoles} showSearch={true}>
        {#snippet item(role)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/access-roles/{role.id}"
                use:link
            >
                <div>
                    <strong class="me-auto">
                        {role.name}
                    </strong>
                    {#if role.description}
                        <small class="d-block text-muted">
                            {role.description}
                        </small>
                    {/if}
                </div>
                <ManagedIcon provider={role.provider} class="ms-auto" />
            </a>
        {/snippet}
    </ItemList>
</div>

<style lang="scss">
    .list-group-item {
        display: flex;
        align-items: center;
    }
</style>
