<script lang="ts">
    import Button from 'ui/Button.svelte'
    import Modal from 'ui/Modal.svelte'
    import Textarea from 'ui/Textarea.svelte'

    interface Props {
        isOpen: boolean
        value: string | undefined
    }

    let { isOpen = $bindable(false), value = $bindable() }: Props = $props()

    let draft = $state('')

    // Opening starts from the saved certificates, so Cancel discards edits.
    $effect(() => {
        if (isOpen) {
            draft = value ?? ''
        }
    })

    function close() {
        isOpen = false
    }

    function save() {
        value = draft.trim() || undefined
        close()
    }

    function clear() {
        value = undefined
        close()
    }
</script>

<Modal bind:open={isOpen} title="Custom CA certificate" size="lg">
    <Textarea
        label="CA certificates (PEM)"
        rows={14}
        placeholder="-----BEGIN CERTIFICATE-----"
        hint="One or more CA certificates in PEM format to trust in addition to the system roots."
        bind:value={draft}
    />

    {#snippet footer()}
        <Button variant="primary" onclick={save}>Save</Button>
        {#if value}
            <Button variant="destructive" onclick={clear}>Clear</Button>
        {/if}
        <Button onclick={close}>Cancel</Button>
    {/snippet}
</Modal>
