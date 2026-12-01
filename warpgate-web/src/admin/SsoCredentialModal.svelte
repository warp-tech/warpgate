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
            email: string,
            subject: string | null,
        ) => void
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let provider: string | null = $state(null)
    let email: string = $state('')
    let subject: string = $state('')
    let validated = $state(false)

    function _save() {
        if (!email && !subject) {
            return
        }
        isOpen = false
        save(provider, email, subject.trim() || null)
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
            email = instance.email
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
                            You don't have any SSO providers configured. Add
                            them to your config file first.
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
