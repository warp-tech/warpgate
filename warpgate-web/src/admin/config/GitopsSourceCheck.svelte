<script lang="ts">
    import type { DryRun } from 'admin/lib/api'
    import Loadable from 'common/Loadable.svelte'
    import { link } from 'svelte-spa-router'
    import Badge from 'ui/Badge.svelte'
    import Callout from 'ui/Callout.svelte'

    interface Props {
        /** A dry run of the saved source */
        check: Promise<DryRun>
    }

    let { check }: Props = $props()
</script>

<Loadable promise={check}>
    {#snippet children(dryRun)}
        {#if dryRun.error}
            <Callout tone="danger"> <pre>{dryRun.error}</pre> </Callout>
        {:else}
            <p>
                <Badge tone="success">Fetched</Badge>
                {#if dryRun.revision}
                    <code>{dryRun.revision.slice(0, 12)}</code>
                {/if}
                from {dryRun.source}:
                {#if dryRun.pending}
                    {dryRun.plan?.length ?? 0}
                    pending changes.
                    <a href="/status/gitops" use:link>Review and sync</a>
                {:else}
                    nothing to apply.
                {/if}
            </p>
        {/if}
    {/snippet}
</Loadable>

<style>
    pre {
        white-space: pre-wrap;
        margin: 0;
    }
</style>
