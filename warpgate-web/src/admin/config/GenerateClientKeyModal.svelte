<script lang="ts">
    import {
        Button,
        Form,
        FormGroup,
        Input,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import { SSHClientKeyKind } from 'admin/lib/api'
    import Modal from 'common/Modal.svelte'

    interface Props {
        isOpen: boolean
        save: (label: string, kind: SSHClientKeyKind) => void
    }

    let { isOpen = $bindable(true), save }: Props = $props()

    let field: HTMLInputElement | undefined = $state()
    let label = $state('')
    let kind = $state<SSHClientKeyKind>(SSHClientKeyKind.Ed25519)
    let validated = $state(false)

    function _save() {
        if (!label) {
            return
        }
        isOpen = false
        save(label, kind)
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal
    toggle={_cancel}
    {isOpen}
    onopen={() => {
        label = ''
        kind = SSHClientKeyKind.Ed25519
        field?.focus()
    }}
>
    <Form
        {validated}
        onsubmit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalBody>
            <FormGroup floating label="Label">
                <Input
                    bind:inner={field}
                    type="text"
                    required
                    bind:value={label}
                />
            </FormGroup>
            <FormGroup floating label="Type">
                <Input type="select" bind:value={kind}>
                    <option value={SSHClientKeyKind.Ed25519}>Ed25519</option>
                    <option value={SSHClientKeyKind.Rsa}>RSA</option>
                    <option value={SSHClientKeyKind.MlDsa44Ed25519}>
                        ML-DSA-44 + Ed25519 (post-quantum)
                    </option>
                </Input>
            </FormGroup>
        </ModalBody>
        <ModalFooter>
            <Button
                type="submit"
                color="primary"
                class="modal-button"
                onclick={() => (validated = true)}
            >
                Save
            </Button>

            <Button class="modal-button" color="secondary" onclick={_cancel}>
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>
