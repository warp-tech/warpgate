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
    import {
        api,
        type PlannedChange,
        type ProviderSync,
        SyncStatus,
        SyncTrigger,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import Loadable from 'common/Loadable.svelte'
    import Fa, { FaLayers } from 'svelte-fa'
    import Badge from 'ui/Badge.svelte'
    import RelativeDate from 'ui/RelativeDate.svelte'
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

<div class="entry">
    {#if item.status === SyncStatus.Failed}
        <Badge tone="danger">Failed</Badge>
    {:else if item.status === SyncStatus.Applied}
        <Badge tone="success">Applied</Badge>
    {:else if item.status === SyncStatus.Unchanged}
        <Badge>Unchanged</Badge>
    {/if}
    <div class="body">
        <div class="line">
            {#if item.revision}
                <code>{item.revision.slice(0, 12)}</code>
            {/if}
            <span class="muted">{TRIGGERS[item.triggeredBy]}</span>
            <button
                type="button"
                class="stats-badges"
                aria-expanded={!!plan}
                onclick={e => {
                    togglePlan()
                    e.preventDefault()
                }}
            >
                {#if item.stats}
                    {@const stats = item.stats}
                    {#if stats.create}
                        <span title="Objects added">
                            <Badge tone="success">
                                <Fa icon={faPlus} />
                                {stats.create}
                            </Badge>
                        </span>
                    {/if}
                    {#if stats.update + stats.adopt}
                        <span title="Objects updated or adopted">
                            <Badge tone="warning">
                                <Fa icon={faPenToSquare} />
                                {stats.update + stats.adopt}
                            </Badge>
                        </span>
                    {/if}
                    {#if stats.guarded}
                        <span
                            title="Deletions held back by the mass-deletion guard"
                        >
                            <Badge tone="danger">
                                <FaLayers>
                                    <Fa icon={faTrashAlt} />
                                    <Fa icon={faSlash} />
                                </FaLayers>
                                {stats.guarded}
                            </Badge>
                        </span>
                    {/if}
                    {#if stats.blocked + stats.collision}
                        <span
                            title="Objects that can't be changed; see the error"
                        >
                            <Badge tone="danger">
                                <Fa icon={faTriangleExclamation} />
                                {stats.blocked + stats.collision}
                            </Badge>
                        </span>
                    {/if}
                    {#if stats._delete}
                        <span title="Objects deleted">
                            <Badge tone="danger">
                                <Fa icon={faTrashAlt} />
                                {stats._delete}
                            </Badge>
                        </span>
                    {/if}
                {/if}
            </button>
        </div>
        <div class="line muted">
            <div>From {item.source}</div>
            <div class="when">
                <RelativeDate date={item.startedAt} />
                {#if item.checkedAt.valueOf() !== item.startedAt.valueOf()}
                    · last checked
                    <RelativeDate date={item.checkedAt} />
                {/if}
            </div>
        </div>
        {#if item.error}
            <pre>{item.error}</pre>
        {/if}
        {#if $adminPermissions.gitopsManage && hasPlan(item) && plan}
            <div class="plan">
                <Loadable promise={plan}>
                    {#snippet children(changes)}
                        <GitopsPlan {changes} applied />
                    {/snippet}
                </Loadable>
            </div>
        {/if}
    </div>
</div>

<style>
    .entry {
        display: flex;
        align-items: flex-start;
        gap: var(--wg-space-sm);
    }

    .body {
        flex: 1;
        min-width: 0;
    }

    .line {
        display: flex;
        align-items: center;
        gap: var(--wg-space-sm);
    }

    .muted {
        color: var(--wg-text-muted);
        font: var(--wg-text-label-sm);
    }

    .when {
        margin-left: auto;
    }

    .plan {
        margin-top: var(--wg-space-sm);
    }

    pre {
        white-space: pre-wrap;
        margin: var(--wg-space-xs) 0 0;
    }

    .stats-badges {
        display: flex;
        align-items: center;
        gap: var(--wg-space-sm);
        margin-left: auto;
        appearance: none;
        border: none;
        background-color: transparent;
        padding: 0;
        cursor: pointer;
    }
</style>
