<script lang="ts">
    import {
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'
    import {
        api,
        type LdapServerResponse,
        TagKind,
        type User,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import TagBadges from 'admin/lib/TagBadges.svelte'
    import TagFilter from 'admin/lib/TagFilter.svelte'
    import TagFilterBadges from 'admin/lib/TagFilterBadges.svelte'
    import { loadTagIndex } from 'admin/lib/tagIndex'
    import { tagQuery } from 'admin/lib/tags'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import { compare as naturalCompareFactory } from 'natural-orderby'
    import { from, map, type Observable } from 'rxjs'
    import { onMount } from 'svelte'
    import { link, push } from 'svelte-spa-router'

    let ldapServers = $state<LdapServerResponse[]>([])
    let tagFilters: string[] = $state([])

    // Colors the tags of every object, whichever the filters show
    loadTagIndex(TagKind.User)
    let search = $state('')

    function addTagFilter(text: string) {
        if (!tagFilters.includes(text)) {
            tagFilters = [...tagFilters, text]
        }
    }

    function getUsers(
        options: LoadOptions,
    ): Observable<PaginatedResponse<User>> {
        return from(
            api.getUsers({
                search: options.search,
                tag: tagQuery(tagFilters),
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

<div>
    <div class="page-summary-bar">
        <h1>users</h1>
        <a
            class="btn btn-primary ms-auto"
            href="/manage/users/create"
            class:disabled={!$adminPermissions.usersCreate}
            use:link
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

    <ItemList
        load={getUsers}
        showSearch={true}
        filtered={tagFilters.length > 0}
        bind:filter={search}
        reloadOn={tagFilters.join()}
        virtual
    >
        {#snippet searchAddon()}
            <TagFilter kind={TagKind.User} bind:filters={tagFilters} />
        {/snippet}
        {#snippet belowSearch()}
            <TagFilterBadges bind:filters={tagFilters} />
        {/snippet}
        {#snippet item(user)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/users/{user.id}"
                use:link
            >
                <div class="item-main">
                    <strong class="me-auto">
                        {user.username}
                    </strong>
                    {#if user.description}
                        <small class="d-block text-muted"
                            >{user.description}</small
                        >
                    {/if}
                    <TagBadges tags={user.tags} onselect={addTagFilter} />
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

    .item-main {
        flex: 1;
        min-width: 0;
    }
</style>
