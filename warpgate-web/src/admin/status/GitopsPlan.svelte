<script lang="ts">
    import 'core-js/actual/map/group-by'

    import { faArrowRight } from '@fortawesome/free-solid-svg-icons'
    import { Badge, type Color } from '@sveltestrap/sveltestrap'
    import { PlanAction, type PlannedChange } from 'admin/lib/api'
    import { link } from 'common/link'
    import { naturalCompare } from 'common/sort'
    import Fa from 'svelte-fa'

    interface Props {
        changes: PlannedChange[]
        /** The plan was applied, so its deleted objects no longer exist */
        applied?: boolean
    }

    let { changes, applied = false }: Props = $props()
    const sortedChanges = $derived(
        [...Map.groupBy(changes, change => change.kind).values()].flatMap(
            group => group.sort((a, b) => naturalCompare(a.name, b.name)),
        ),
    )

    const ACTIONS: Record<PlanAction, { label: string; color: Color }> = {
        [PlanAction.Create]: { label: 'Create', color: 'success' },
        [PlanAction.Update]: { label: 'Update', color: 'warning' },
        [PlanAction.Adopt]: { label: 'Adopt', color: 'warning' },
        [PlanAction.Delete]: { label: 'Delete', color: 'danger' },
        [PlanAction.Blocked]: { label: 'Blocked', color: 'danger' },
        [PlanAction.Guarded]: {
            label: 'Delete (needs a forced sync)',
            color: 'danger',
        },
        [PlanAction.Collision]: { label: 'Collision', color: 'danger' },
        [PlanAction.WouldPrune]: {
            label: 'Keep (pruning is off)',
            color: 'secondary',
        },
        [PlanAction.Unchanged]: { label: 'Unchanged', color: 'secondary' },
    }

    function href(change: PlannedChange): string | undefined {
        if (!change.id || (applied && change.action === PlanAction.Delete)) {
            return undefined
        }
        switch (change.kind) {
            case 'Target':
                return `/manage/targets/${change.id}`
            case 'TargetGroup':
                return `/manage/target-groups/${change.id}`
            case 'Role':
                return `/manage/access-roles/${change.id}`
            case 'SshClientKey':
                return '/manage/ssh'
            default:
                return undefined
        }
    }
</script>

<div class="plan">
    {#each sortedChanges as change, i (i)}
        {const action = $derived(ACTIONS[change.action])}
        {const url = $derived(href(change))}
        <div class="change-row">
            <div class="action-slot">
                <Badge color={action.color}> {action.label} </Badge>
            </div>
            <Badge color="secondary"> {change.kind} </Badge>
            {#if url}
                <a href={url} {@attach link}><strong>{change.name}</strong></a>
            {:else}
                <strong>{change.name}</strong>
            {/if}
            {#if change.reason}
                <div class="text-muted small">{change.reason}</div>
            {/if}
        </div>
        {#each change.fields as field (field.path)}
            <div class="field-change small font-monospace">
                <div class="action-slot"></div>
                {field.path}:
                {#if field.credential}
                    <Badge color="warning" class="font-monospace">
                        Changed
                    </Badge>
                {:else}
                    <Badge color="danger" class="font-monospace">
                        {JSON.stringify(field.from ?? null)}
                    </Badge>
                    <Fa icon={faArrowRight} size="sm" />
                    <Badge color="success" class="font-monospace">
                        {JSON.stringify(field.to ?? null)}
                    </Badge>
                {/if}
            </div>
        {/each}
    {/each}
</div>

<style>
    .plan {
        overflow: auto;
        display: flex;
        flex-direction: column;
        gap: 0.5rem;
    }

    .change-row {
        display: flex;
        align-items: center;
        gap: 0.5rem;
    }

    .action-slot {
        min-width: 70px;
        text-align: right;
    }

    .field-change {
        display: flex;
        align-items: center;
        gap: 0.5rem;
        font-size: 0.75rem;
    }
</style>
