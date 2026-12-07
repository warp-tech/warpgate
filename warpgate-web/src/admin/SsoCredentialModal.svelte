<script lang="ts">
    import {
        Alert,
        Button,
        Form,
        FormGroup,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import Loadable from 'common/Loadable.svelte'
    import { api, type SsoProviderDescription } from 'gateway/lib/api'
    import type { ExistingSsoCredential, NewSsoCredential } from './lib/api'

    interface Props {
        isOpen: boolean
        instance: ExistingSsoCredential | null
        save: (credential: NewSsoCredential) => void
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let provider = $state('')
    let claimValue = $state('')
    let validated = $state(false)
    let providers = $state<SsoProviderDescription[]>()
    const providersRequest = api.getSsoProviders()
    const selectedProvider = $derived(providers?.find(p => p.name === provider))
    const claimName = $derived(instance?.claim.name ?? selectedProvider?.matchingClaim ?? 'email')

    function _save() {
        isOpen = false
        save({
            provider,
            claim: { name: claimName, value: claimValue },
        })
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal
    toggle={_cancel}
    {isOpen}
    on:open={() => {
        provider = instance?.provider ?? ''
        claimValue = instance?.claim.value ?? ''
    }}
>
    <Form
        {validated}
        on:submit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalBody>
            <Loadable promise={providersRequest} bind:value={providers}>
                {#snippet children(providers)}
                    {#if !providers.length}
                        <Alert color="warning">
                            You don't have any SSO providers configured. Add
                            them to your config file first.
                        </Alert>
                    {/if}
                    <FormGroup floating label="SSO provider">
                        <Input
                            bind:value={provider}
                            type="select"
                            required
                            on:change={() => {
                                if (!instance) claimValue = ''
                            }}
                        >
                            <option value="" disabled>Select a provider</option>
                            {#if instance?.provider && !providers.some(p => p.name === instance?.provider)}
                                <option value={instance.provider}>{instance.provider}</option>
                            {/if}
                            {#each providers as provider (provider.name)}
                                <option value={provider.name}>
                                    {provider.label ?? provider.name}
                                </option>
                            {/each}
                        </Input>
                    </FormGroup>

                    <FormGroup
                        floating
                        label={claimName === 'email' ? 'E-mail' : claimName}
                    >
                        <Input
                            type={claimName === 'email' ? 'email' : 'text'}
                            required
                            bind:value={claimValue}
                        />
                    </FormGroup>
                {/snippet}
            </Loadable>
        </ModalBody>
        <ModalFooter>
            <Button
                type="submit"
                color="primary"
                class="modal-button"
                disabled={!providers || !provider}
                on:click={() => (validated = true)}
            >
                Save
            </Button>

            <Button class="modal-button" color="secondary" on:click={_cancel}>
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>
