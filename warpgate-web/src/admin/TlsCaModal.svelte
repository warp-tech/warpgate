<script lang="ts">
    import {
        Button,
        FormGroup,
        ModalBody,
        ModalFooter,
        ModalHeader,
    } from '@sveltestrap/sveltestrap'
    import Modal from 'common/Modal.svelte'

    interface Props {
        isOpen: boolean
        value: string | undefined
    }

    let { isOpen = $bindable(false), value = $bindable() }: Props = $props()

    let draft = $state('')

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

<Modal toggle={close} {isOpen} size="lg" onopen={() => (draft = value ?? '')}>
    <ModalBody>
        <FormGroup>
            <textarea
                class="form-control font-monospace"
                rows="14"
                maxlength="262144"
                placeholder="-----BEGIN CERTIFICATE-----"
                bind:value={draft}
            ></textarea>
        </FormGroup>
        <small class="text-muted">
            One or more CA certificates in PEM format to trust in addition to
            the system roots.
        </small>
    </ModalBody>
    <ModalFooter>
        <Button class="modal-button" color="primary" onclick={save}>
            Save
        </Button>
        {#if value}
            <Button class="modal-button" color="danger" onclick={clear}>
                Clear
            </Button>
        {/if}
        <Button class="modal-button" color="secondary" onclick={close}>
            Cancel
        </Button>
    </ModalFooter>
</Modal>
