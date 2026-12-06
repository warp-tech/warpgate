<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { type AuditWebhook, api } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import EmptyState from 'common/EmptyState.svelte'
    import ItemList, {
        type Column,
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import ListOverflowMenu from 'common/ListOverflowMenu.svelte'
    import { from, map, type Observable } from 'rxjs'
    import { link } from 'svelte-spa-router'

    function load(
        options: LoadOptions,
    ): Observable<PaginatedResponse<AuditWebhook>> {
        const search = options.search?.toLowerCase()
        return from(api.getAuditWebhooks()).pipe(
            map(destinations => {
                const items = search
                    ? destinations.filter(destination =>
                          destination.id.toLowerCase().includes(search),
                      )
                    : destinations
                return { items, offset: 0, total: items.length }
            }),
        )
    }

    const columns: Column<AuditWebhook>[] = [
        { id: 'id', label: 'Destination ID', cell: idCell, grow: true },
        { id: 'enabled', label: 'Enabled', cell: enabledCell },
        { id: 'events', label: 'Events', cell: eventsCell },
        { id: 'url', label: 'URL', cell: urlCell },
        { id: 'secret', label: 'Secret', cell: secretCell },
    ]
</script>

{#snippet idCell(destination: AuditWebhook)}
    <strong class="text-break">{destination.id}</strong>
{/snippet}
{#snippet enabledCell(destination: AuditWebhook)}
    <span>Enabled: {destination.enabled ? 'Yes' : 'No'}</span>
{/snippet}
{#snippet eventsCell(destination: AuditWebhook)}
    <span class="text-break"
        >Events: {destination.events.join(', ') || 'All'}</span
    >
{/snippet}
{#snippet urlCell(destination: AuditWebhook)}
    <span class="text-break">URL: {destination.url}</span>
{/snippet}
{#snippet secretCell(destination: AuditWebhook)}
    <span
        >Secret: {destination.hasSecret ? 'Configured' : 'Not configured'}</span
    >
{/snippet}

<div class="container-max-lg">
    <div class="page-summary-bar">
        <h1>audit webhooks</h1>
        {#if $adminPermissions.configEdit}
            <a
                class="btn btn-primary ms-auto"
                href="/manage/audit-webhooks/create"
                use:link
            >
                Add a destination
            </a>
        {/if}
    </div>

    {#if $adminPermissions.configEdit}
        <ItemList
            {load}
            {columns}
            showSearch={true}
            storageKey="admin-audit-webhooks"
        >
            {#snippet empty()}
                <EmptyState
                    title="No audit webhook destinations yet"
                    hint="Add a destination to receive audit events as JSON"
                />
            {/snippet}
            {#snippet header(_items, groupControls, columnControls)}
                <ListOverflowMenu {groupControls} {columnControls} />
            {/snippet}
            {#snippet item(destination, cells)}
                <a
                    class="list-group-item list-group-item-action"
                    href="/manage/audit-webhooks/{destination.id}"
                    use:link
                >
                    {@render cells(destination)}
                </a>
            {/snippet}
        </ItemList>
    {:else}
        <Alert color="warning"
            >Configuration edit permission is required.</Alert
        >
    {/if}
</div>
