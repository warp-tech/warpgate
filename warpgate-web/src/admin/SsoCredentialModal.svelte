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
    import { api } from 'gateway/lib/api'
    import type { ExistingSsoCredential } from './lib/api'

    interface Props {
        isOpen: boolean
        instance: ExistingSsoCredential | null
        save: (
            provider: string | null,
            email: string | null,
            subject: string | null,
        ) => void
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let provider: string | null = $state(null)
    let email: string = $state('')
    let subject: string = $state('')
    let validated = $state(false)

    function _save() {
        isOpen = false
        save(provider, email.trim() || null, subject.trim() || null)
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal
    toggle={_cancel}
    {isOpen}
    on:open={() => {
        if (instance) {
            provider = instance.provider ?? null
            email = instance.email ?? ''
            subject = instance.subject ?? ''
        }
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
            <Loadable promise={api.getSsoProviders()}>
                {#snippet children(providers)}
                    {@const matchesBySubject = providers.find(
                        p => p.name === provider,
                    )?.supportsSubjectMatching}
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
                        <Input bind:value={provider} type="select">
                            <option value={null} selected>Any</option>
                            {#each providers as provider (provider.name)}
                                <option value={provider.name}>
                                    {provider.label ?? provider.name}
                                </option>
                            {/each}
                        </Input>
                    </FormGroup>

                    <FormGroup floating label="E-mail">
                        <Input
                            type="email"
                            required={!matchesBySubject}
                            bind:value={email}
                        />
                    </FormGroup>

                    {#if matchesBySubject}
                        <FormGroup floating label="Subject (sub)" spacing="0">
                            <Input
                                type="text"
                                required
                                maxlength={255}
                                bind:value={subject}
                            />
                        </FormGroup>
                    {/if}
                {/snippet}
            </Loadable>
        </ModalBody>
        <ModalFooter>
            <Button
                type="submit"
                color="primary"
                class="modal-button"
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
