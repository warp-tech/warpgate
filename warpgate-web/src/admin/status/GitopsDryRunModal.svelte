<script lang="ts">
    import {
        Alert,
        Button,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import type { DryRun } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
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

<Modal isOpen={!!dryRun} toggle={close} size="lg">
    <ModalBody>
        {#if dryRun}
            <div class="text-muted small mb-3">
                From {dryRun.source}
                {#if dryRun.revision}
                    at <code>{dryRun.revision.slice(0, 12)}</code>
                {/if}
            </div>
            {#if dryRun.error}
                <Alert color="danger"
                    ><pre class="mb-0">{dryRun.error}</pre></Alert
                >
            {/if}
            <GitopsPlan changes={dryRun.plan ?? []} />
            {#if dryRun.unchanged}
                <div class="text-muted">{dryRun.unchanged} unchanged</div>
            {/if}
            {#if !dryRun.pending && !dryRun.error}
                <div>Nothing to apply.</div>
            {/if}
        {/if}
    </ModalBody>
    <ModalFooter>
        {#if dryRun?.pending}
            <AsyncButton
                color="primary"
                class="modal-button"
                click={async () => {
                    await sync()
                    close()
                }}
            >
                Sync now
            </AsyncButton>
        {/if}
        <Button class="modal-button" color="secondary" onclick={close}>
            Close
        </Button>
    </ModalFooter>
</Modal>

<style>
    pre {
        white-space: pre-wrap;
    }
</style>
