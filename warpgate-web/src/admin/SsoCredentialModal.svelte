<script lang="ts">
    import {
        Alert,
        Button,
        Form,
        FormGroup,
        Input,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Loadable from 'common/Loadable.svelte'
    import Modal from 'common/Modal.svelte'
    import { api, type SsoProviderDescription } from 'gateway/lib/api'
    import type { ExistingSsoCredential } from './lib/api'

    interface Props {
        isOpen: boolean
        instance: ExistingSsoCredential | null
        save: (
            providerId: string,
            bootstrapValue: string | null,
            subject: string | null,
        ) => void
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let providerId = $state('')
    let bootstrapValue = $state('')
    let subject = $state('')
    let validated = $state(false)

    let providers = $state<SsoProviderDescription[]>([])
    // Only active providers are listed
    const listed = $derived(providers.some(p => p.id === providerId))
    const bootstrapClaim = $derived(
        listed
            ? providers.find(p => p.id === providerId)?.bootstrapClaim
            : instance?.bootstrapClaim,
    )
    // A value that the form does not show is kept
    const hiddenValue = $derived(
        instance?.providerId === providerId
            ? instance.bootstrapValue
            : undefined,
    )

    async function load() {
        providers = await api.getSsoProviders()
        providerId ||= providers[0]?.id ?? ''
    }

    function _save() {
        isOpen = false
        save(
            providerId,
            (bootstrapClaim ? bootstrapValue.trim() : hiddenValue) || null,
            subject.trim() || null,
        )
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal
    toggle={_cancel}
    {isOpen}
    onopen={() => {
        if (instance) {
            providerId = instance.providerId
            bootstrapValue = instance.bootstrapValue ?? ''
            subject = instance.subject ?? ''
        }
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
            <Loadable promise={load()}>
                {#if !providers.length}
                    <Alert color="warning">
                        No SSO providers are configured. Add one under
                        <a href="#/config/sso-providers" target="_blank">
                            SSO providers
                        </a>
                        first.
                    </Alert>
                {/if}
                <FormGroup floating label="SSO provider">
                    <Input bind:value={providerId} type="select" required>
                        {#if instance && !listed}
                            <option value={instance.providerId}>
                                {instance.providerName} (inactive)
                            </option>
                        {/if}
                        {#each providers as provider (provider.id)}
                            <option value={provider.id}>
                                {provider.label ?? provider.name}
                            </option>
                        {/each}
                    </Input>
                </FormGroup>

                {#if bootstrapClaim}
                    <FormGroup
                        floating
                        label={bootstrapClaim === 'email'
                            ? 'E-mail'
                            : bootstrapClaim}
                    >
                        <Input
                            type={bootstrapClaim === 'email' ? 'email' : 'text'}
                            required={!subject.trim()}
                            maxlength={255}
                            bind:value={bootstrapValue}
                        />
                    </FormGroup>
                {/if}

                <FormGroup floating label="Subject (optional)">
                    <Input
                        type="text"
                        required={!bootstrapClaim}
                        maxlength={255}
                        bind:value={subject}
                    />
                </FormGroup>
                <HelpText>
                    Automatically filled in on first login. Uniquely identifies
                    the user.
                </HelpText>
            </Loadable>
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
