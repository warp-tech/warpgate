<script lang="ts">
    import {
        Alert,
        Button,
        FormGroup,
        Modal,
        ModalBody,
        ModalFooter,
        ModalHeader,
    } from '@sveltestrap/sveltestrap'
    import { api, type Target } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { replace } from 'svelte-spa-router'

    interface Props {
        // The target to clone; the modal is open while this is set
        source: Target | undefined
        onClose: () => void
    }

    const { source, onClose }: Props = $props()

    let name = $state('')
    let error: string | undefined = $state()

    $effect(() => {
        if (source) {
            name = `${source.name} (copy)`
            error = undefined
        }
    })

    async function clone() {
        if (!source) return
        error = undefined
        try {
            // Use the saved configuration with unredacted secrets
            const saved = await api.getTarget({ id: source.id })
            const copy = await api.createTarget({
                targetDataRequest: { ...saved, name: name.trim() },
            })
            if ($adminPermissions.accessRolesAssign) {
                const roles = await api.getTargetRoles(saved)
                await Promise.all(
                    roles.map(role =>
                        api.addTargetRole({ id: copy.id, roleId: role.id }),
                    ),
                )
            }
            onClose()
            replace(`/manage/targets/${copy.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<Modal isOpen={!!source} toggle={onClose}>
    <form
        onsubmit={e => {
            e.preventDefault()
            clone()
        }}
    >
        <ModalHeader>Clone {source?.name}</ModalHeader>
        <ModalBody>
            {#if error}
                <Alert color="danger">{error}</Alert>
            {/if}
            <FormGroup floating label="New target name">
                <!-- svelte-ignore a11y_autofocus -->
                <input
                    class="form-control"
                    autofocus
                    required
                    bind:value={name}
                >
            </FormGroup>
            <HelpText>
                All settings, including credentials, are copied.
                {#if $adminPermissions.accessRolesAssign}
                    Role assignments are copied too.
                {/if}
            </HelpText>
        </ModalBody>
        <ModalFooter>
            <AsyncButton
                color="primary"
                class="modal-button"
                type="button"
                click={clone}
                disabled={!name.trim()}
            >
                Clone
            </AsyncButton>
            <Button
                color="secondary"
                class="modal-button"
                type="button"
                on:click={onClose}
            >
                Cancel
            </Button>
        </ModalFooter>
    </form>
</Modal>
