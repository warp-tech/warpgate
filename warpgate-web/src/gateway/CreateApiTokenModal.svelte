<script lang="ts">
    import {
        Button,
        Form,
        FormGroup,
        Input,
        ModalBody,
        ModalFooter,
        ModalHeader,
    } from '@sveltestrap/sveltestrap'
    import { formatDurationAsHumantime } from 'common/duration'
    import { toLocalISO } from 'common/helpers'
    import Modal from 'common/Modal.svelte'
    import { serverInfo } from 'gateway/lib/store'

    interface Props {
        isOpen: boolean
        create: (label: string, expiry: Date) => void
        initialLabel?: string
        initialExpiryMs?: number
    }

    let defaultDurationMs = 1000 * 60 * 60 * 24 * 7
    const maxDurationMs = $serverInfo?.maxApiTokenDurationSeconds
        ? $serverInfo.maxApiTokenDurationSeconds * 1000
        : null
    defaultDurationMs = maxDurationMs
        ? Math.min(maxDurationMs, defaultDurationMs)
        : defaultDurationMs

    let {
        isOpen = $bindable(true),
        create,
        initialLabel = '',
        initialExpiryMs = defaultDurationMs,
    }: Props = $props()

    let validatedInitialExpiryMs = $derived(
        maxDurationMs
            ? Math.min(initialExpiryMs, maxDurationMs)
            : initialExpiryMs,
    )

    // svelte-ignore state_referenced_locally
    let label = $state(initialLabel)
    // To the minute: a seconds part would fail the input's default 60 s step.
    function toInputValue(date: Date): string {
        return toLocalISO(date).slice(0, 16)
    }

    // svelte-ignore state_referenced_locally
    let expiry = $state(
        toInputValue(new Date(Date.now() + validatedInitialExpiryMs)),
    )
    let maxExpiryDate = $derived(
        maxDurationMs ? new Date(Date.now() + maxDurationMs) : undefined,
    )
    let maxExpiry = $derived(
        maxExpiryDate ? toInputValue(maxExpiryDate) : undefined,
    )
    let field: HTMLInputElement | undefined = $state()
    let validated = $state(false)

    function _save() {
        create(label, new Date(expiry))
        _cancel()
    }

    function _cancel() {
        isOpen = false
        label = ''
    }
</script>

<Modal toggle={_cancel} {isOpen} onopen={() => field?.focus()}>
    <Form
        {validated}
        onsubmit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalHeader> New API token </ModalHeader>
        <ModalBody>
            <FormGroup floating label="Descriptive label">
                <Input bind:inner={field} required bind:value={label} />
            </FormGroup>

            <FormGroup floating label="Expiry" spacing="0">
                <Input
                    type="datetime-local"
                    max={maxExpiry}
                    bind:value={expiry}
                />
                {#if maxDurationMs !== null}
                    <small class="text-muted">
                        Maximum:
                        {formatDurationAsHumantime(maxDurationMs / 1000)}
                    </small>
                {/if}
            </FormGroup>
        </ModalBody>
        <ModalFooter>
            <Button
                color="primary"
                class="modal-button"
                onclick={() => (validated = true)}
            >
                Create
            </Button>

            <Button color="secondary" class="modal-button" onclick={_cancel}>
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>
