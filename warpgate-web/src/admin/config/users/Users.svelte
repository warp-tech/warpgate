<script lang="ts">
    import {
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'
    import { api, type LdapServerResponse, type User } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import { link } from 'common/link'
    import { compare as naturalCompareFactory } from 'natural-orderby'
    import { from, map, type Observable } from 'rxjs'
    import { onMount } from 'svelte'
    import { push } from 'svelte-spa-router'

    let ldapServers = $state<LdapServerResponse[]>([])

    function getUsers(
        options: LoadOptions,
    ): Observable<PaginatedResponse<User>> {
        return from(
            api.getUsers({
                search: options.search,
            }),
        ).pipe(
            map(users => {
                const sorted = users.sort((a, b) =>
                    naturalCompareFactory()(
                        a.username.toLowerCase(),
                        b.username.toLowerCase(),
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

    onMount(() => {
        api.getLdapServers().then(servers => {
            ldapServers = servers
        })
    })
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>users</h1>
        <a
            class={[
                'btn btn-primary ms-auto',
                { disabled: !$adminPermissions.usersCreate },
            ]}
            href="/manage/users/create"
            {@attach link}
        >
            Add a user
        </a>
        {#if ldapServers.length > 0}
            <Dropdown>
                <DropdownToggle caret> Add from LDAP </DropdownToggle>
                <DropdownMenu>
                    {#each ldapServers as server (server.id)}
                        <DropdownItem
                            onclick={() => {
                                push(`/config/ldap-servers/${server.id}/users`)
                            }}
                            disabled={!$adminPermissions.usersCreate}
                        >
                            {server.name}
                        </DropdownItem>
                    {/each}
                </DropdownMenu>
            </Dropdown>
        {/if}
    </div>

    <ItemList load={getUsers} showSearch={true} virtual>
        {#snippet item(user)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/users/{user.id}"
                {@attach link}
            >
                <div>
                    <strong class="me-auto">
                        {user.username}
                    </strong>
                    {#if user.description}
                        <small class="d-block text-muted"
                            >{user.description}</small
                        >
                    {/if}
                </div>
                {#if user.ldapServerId}
                    <span class="badge bg-info ms-auto"> LDAP </span>
                {/if}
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
