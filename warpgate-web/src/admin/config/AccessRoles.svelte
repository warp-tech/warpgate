<script lang="ts">
    import { api, type Role, TagKind } from 'admin/lib/api'
    import ManagedIcon from 'admin/lib/ManagedIcon.svelte'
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
    import { link } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'

    let tagFilters: string[] = $state([])

    // Colors the tags of every object, whichever the filters show
    loadTagIndex(TagKind.Role)
    let search = $state('')

    function addTagFilter(text: string) {
        if (!tagFilters.includes(text)) {
            tagFilters = [...tagFilters, text]
        }
    }

    function getRoles(
        options: LoadOptions,
    ): Observable<PaginatedResponse<Role>> {
        return from(
            api.getRoles({
                search: options.search,
                tag: tagQuery(tagFilters),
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

<div>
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

    <ItemList
        load={getRoles}
        showSearch={true}
        filtered={tagFilters.length > 0}
        bind:filter={search}
        reloadOn={tagFilters.join()}
    >
        {#snippet searchAddon()}
            <TagFilter kind={TagKind.Role} bind:filters={tagFilters} />
        {/snippet}
        {#snippet belowSearch()}
            <TagFilterBadges bind:filters={tagFilters} />
        {/snippet}
        {#snippet item(role)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/access-roles/{role.id}"
                use:link
            >
                <div class="item-main">
                    <strong class="me-auto">
                        {role.name}
                    </strong>
                    {#if role.description}
                        <small class="d-block text-muted">
                            {role.description}
                        </small>
                    {/if}
                    <TagBadges tags={role.tags} onselect={addTagFilter} />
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

    .item-main {
        flex: 1;
        min-width: 0;
    }
</style>
