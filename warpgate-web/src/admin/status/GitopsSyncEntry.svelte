<script lang="ts">
    import {
        faPenToSquare,
        faTrashAlt,
    } from '@fortawesome/free-regular-svg-icons'
    import {
        faPlus,
        faSlash,
        faTriangleExclamation,
    } from '@fortawesome/free-solid-svg-icons'
    import { Badge, Button } from '@sveltestrap/sveltestrap'
    import {
        api,
        type PlannedChange,
        type ProviderSync,
        SyncStatus,
        SyncTrigger,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import Fa, { FaLayers } from 'svelte-fa'
    import GitopsPlan from './GitopsPlan.svelte'

    interface Props {
        item: ProviderSync
    }

    let { item }: Props = $props()

    const TRIGGERS: Record<SyncTrigger, string> = {
        [SyncTrigger.Startup]: 'On startup',
        [SyncTrigger.Interval]: 'Scheduled',
        [SyncTrigger.Api]: 'Manual sync',
        [SyncTrigger.Webhook]: 'Webhook',
        [SyncTrigger.Cli]: 'Command line',
    }

    // Set while the entry's changes are shown
    let plan: Promise<PlannedChange[]> | undefined = $state()

    function togglePlan(): void {
        if (!$adminPermissions.gitopsManage || !hasPlan(item)) {
            return
        }
        plan = plan ? undefined : api.getGitopsSyncPlan({ id: item.id })
    }

    function hasPlan(item: ProviderSync): boolean {
        return !!item.stats && Object.values(item.stats).some(Boolean)
    }
</script>

<div class="d-flex align-items-start gap-2">
    {#if item.status === SyncStatus.Failed}
        <Badge color="danger"> Failed </Badge>
    {:else if item.status === SyncStatus.Applied}
        <Badge color="success"> Applied </Badge>
    {:else if item.status === SyncStatus.Unchanged}
        <Badge color="secondary"> Unchanged </Badge>
    {/if}
    <div class="w-100">
        <div class="d-flex align-items-center gap-2">
            {#if item.revision}
                <code>{item.revision.slice(0, 12)}</code>
            {/if}
            <span class="text-muted">{TRIGGERS[item.triggeredBy]}</span>
            <button
                type="button"
                class="ms-auto d-flex align-items-center gap-2 stats-badges"
                onclick={e => {
                    togglePlan()
                    e.preventDefault()
                }}
            >
                {#if item.stats}
                    {const stats = $derived(item.stats)}
                    {#if stats.create}
                        <Badge
                            color="success"
                            title="Objects added"
                            class="d-flex align-items-center gap-1"
                        >
                            <Fa icon={faPlus} />
                            {stats.create}
                        </Badge>
                    {/if}
                    {#if stats.update + stats.adopt}
                        <Badge
                            color="warning"
                            title="Objects updated or adopted"
                            class="d-flex align-items-center gap-1"
                        >
                            <Fa icon={faPenToSquare} />
                            {stats.update + stats.adopt}
                        </Badge>
                    {/if}
                    {#if stats.guarded}
                        <Badge
                            color="danger"
                            title="Deletions held back by the mass-deletion guard"
                            class="d-flex align-items-center gap-1"
                        >
                            <FaLayers>
                                <Fa icon={faTrashAlt} />
                                <Fa icon={faSlash} />
                            </FaLayers>
                            {stats.guarded}
                        </Badge>
                    {/if}
                    {#if stats.blocked + stats.collision}
                        <Badge
                            color="danger"
                            title="Objects that can't be changed; see the error"
                            class="d-flex align-items-center gap-1"
                        >
                            <Fa icon={faTriangleExclamation} />
                            {stats.blocked + stats.collision}
                        </Badge>
                    {/if}
                    {#if stats._delete}
                        <Badge
                            color="danger"
                            title="Objects deleted"
                            class="d-flex align-items-center gap-1"
                        >
                            <Fa icon={faTrashAlt} />
                            {stats._delete}
                        </Badge>
                    {/if}
                {/if}
            </button>
        </div>
        <div class="d-flex align-items-center text-muted small">
            <div>From {item.source}</div>
            <div class="ms-auto">
                <RelativeDate date={item.startedAt} />
                {#if item.checkedAt.valueOf() !== item.startedAt.valueOf()}
                    · last checked
                    <RelativeDate date={item.checkedAt} />
                {/if}
            </div>
        </div>
        {#if item.error}
            <pre class="mt-1 mb-0">{item.error}</pre>
        {/if}
        {#if $adminPermissions.gitopsManage && hasPlan(item)}
            {#if plan}
                <div class="mt-2">
                    <Loadable promise={plan}>
                        {#snippet children(changes)}
                            <GitopsPlan {changes} applied />
                        {/snippet}
                    </Loadable>
                </div>
            {/if}
        {/if}
    </div>
</div>

<style>
    pre {
        white-space: pre-wrap;
    }

    .stats-badges {
        appearance: none;
        -webkit-appearance: none;
        -moz-appearance: none;
        border: none;
        background-color: transparent;
        padding: 0;
        margin: 0;
    }
</style>
