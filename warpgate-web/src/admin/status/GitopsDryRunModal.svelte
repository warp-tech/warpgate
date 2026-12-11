<script lang="ts">
    import type { DryRun } from 'admin/lib/api'
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import Modal from 'ui/Modal.svelte'
    import GitopsPlan from './GitopsPlan.svelte'

    interface Props {
        /** The modal is open while this is set */
        dryRun: DryRun | undefined
        sync: () => Promise<void>
    }

    let { dryRun = $bindable(), sync }: Props = $props()

    function close() {
        dryRun = undefined
    }
</script>

<Modal open={!!dryRun} title="Dry run" size="lg" onclose={close}>
    {#if dryRun}
        <p class="from">
            From {dryRun.source}
            {#if dryRun.revision}
                at <code>{dryRun.revision.slice(0, 12)}</code>
            {/if}
        </p>
        {#if dryRun.error}
            <Callout tone="danger"> <pre>{dryRun.error}</pre> </Callout>
        {/if}
        <GitopsPlan changes={dryRun.plan ?? []} />
        {#if dryRun.unchanged}
            <p class="from">{dryRun.unchanged} unchanged</p>
        {/if}
        {#if !dryRun.pending && !dryRun.error}
            <p>Nothing to apply.</p>
        {/if}
    {/if}

    {#snippet footer()}
        {#if dryRun?.pending}
            <Button
                variant="primary"
                click={async () => {
                    await sync()
                    close()
                }}
            >
                Sync now
            </Button>
        {/if}
        <Button onclick={close}>Close</Button>
    {/snippet}
</Modal>

<style>
    pre {
        white-space: pre-wrap;
        margin: 0;
    }

    .from {
        color: var(--wg-text-muted);
        font: var(--wg-text-label-sm);
    }
</style>
