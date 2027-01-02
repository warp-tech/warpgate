<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { api, type SecretBackend } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { invalidateSecretBackends } from 'common/SecretRefInput.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { push, replace } from 'svelte-spa-router'
    import {
        type SecretBackendForm,
        secretBackendRequest,
        secretBackendToForm,
    } from './common'
    import SecretBackendFields from './SecretBackendFields.svelte'
    import SecretBackendPreview from './SecretBackendPreview.svelte'

    interface Props {
        form: SecretBackendForm
        // Absent while creating
        backend?: SecretBackend
    }

    let { form = $bindable(), backend = $bindable() }: Props = $props()

    let error = $state<string | null>(null)

    async function run(action: () => Promise<void>) {
        error = null
        try {
            await action()
        } catch (e) {
            error = await stringifyError(e)
            throw e
        }
    }

    const save = () =>
        run(async () => {
            const request = secretBackendRequest(form)
            if (backend) {
                backend = await api.updateSecretBackend({
                    id: backend.id,
                    secretBackendRequest: request,
                })
                invalidateSecretBackends()
                form = secretBackendToForm(backend)
            } else {
                const created = await api.createSecretBackend({
                    secretBackendRequest: request,
                })
                invalidateSecretBackends()
                replace(`/config/secret-backends/${created.id}`)
            }
        })

    async function remove() {
        if (
            !backend ||
            !confirm(`Delete the secret backend ${backend.name}?`)
        ) {
            return
        }
        const { id } = backend
        await run(async () => {
            await api.deleteSecretBackend({ id })
            invalidateSecretBackends()
            push('/config/secret-backends')
        })
    }
</script>

<form
    onsubmit={e => {
        e.preventDefault()
    }}
>
    <SecretBackendFields bind:form {backend} />

    {#if error}
        <Alert color="danger" class="mt-3">{error}</Alert>
    {/if}

    <StickyActionBar>
        {#snippet start()}
            <SecretBackendPreview
                request={() => ({
                    id: backend?.id,
                    backend: secretBackendRequest(form),
                })}
                bind:error
            />
        {/snippet}
        {#if backend}
            <AsyncButton type="submit" color="primary" click={save}>
                Update
            </AsyncButton>
            <AsyncButton
                type="button"
                formnovalidate
                color="danger"
                click={remove}
            >
                Remove
            </AsyncButton>
        {:else}
            <AsyncButton type="submit" color="primary" click={save}>
                Create backend
            </AsyncButton>
        {/if}
    </StickyActionBar>
</form>
