<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { api, type SsoProvider } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { navigateToExternalUrl } from 'common/helpers'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { api as gatewayApi } from 'gateway/lib/api'
    import { reloadServerInfo } from 'gateway/lib/store'
    import { push, replace } from 'svelte-spa-router'
    import {
        type SsoProviderForm,
        ssoProviderConfig,
        ssoProviderRequest,
        ssoProviderToForm,
    } from './common'
    import SsoProviderFields from './SsoProviderFields.svelte'

    interface Props {
        form: SsoProviderForm
        // Absent while creating
        provider?: SsoProvider
    }

    let { form = $bindable(), provider = $bindable() }: Props = $props()

    let error = $state<string | null>(null)
    let verificationError = $state<string | null>(null)

    async function save(skipVerification: boolean) {
        error = null
        verificationError = null
        try {
            if (!skipVerification) {
                const check = await api.testSsoProvider({
                    ssoProviderConfig: ssoProviderConfig(form),
                })
                if (check.error) {
                    verificationError = check.error
                    throw new Error(check.error)
                }
            }
            const request = ssoProviderRequest(form, skipVerification)
            if (provider) {
                provider = await api.updateSsoProvider({
                    id: provider.id,
                    ssoProviderRequest: request,
                })
                form = ssoProviderToForm(provider)
                reloadServerInfo()
            } else {
                const created = await api.createSsoProvider({
                    ssoProviderRequest: request,
                })
                reloadServerInfo()
                replace(`/config/sso-providers/${created.id}`)
            }
        } catch (e) {
            if (!verificationError) {
                error = await stringifyError(e)
            }
            throw e
        }
    }

    async function remove() {
        if (!provider) {
            return
        }
        const count = provider.credentialCount
        const impact = count
            ? `${count} SSO credential${count === 1 ? '' : 's'} of users will be deleted with it.`
            : ''
        if (!confirm(`Delete the SSO provider ${provider.name}? ${impact}`)) {
            return
        }
        error = null
        try {
            await api.deleteSsoProvider({ id: provider.id })
            reloadServerInfo()
            push('/config/sso-providers')
        } catch (e) {
            error = await stringifyError(e)
            throw e
        }
    }

    async function testLogin() {
        if (!provider) {
            return
        }
        error = null
        try {
            const { url } = await gatewayApi.startSso({
                name: provider.name,
                test: true,
                next: `/@warpgate/admin#/config/sso-providers/${provider.id}`,
            })
            navigateToExternalUrl(url)
        } catch (e) {
            error = await stringifyError(e)
            throw e
        }
    }
</script>

<form
    onsubmit={e => {
        e.preventDefault()
    }}
>
    <SsoProviderFields bind:form bind:error {provider} />

    {#if verificationError}
        <Alert color="warning" class="mt-3">
            Could not reach the provider: {verificationError}
            <AsyncButton
                type="button"
                color="link"
                class="p-0 d-block"
                click={() => save(true)}
            >
                Save anyway
            </AsyncButton>
        </Alert>
    {/if}
    {#if error}
        <Alert color="danger" class="mt-3">{error}</Alert>
    {/if}

    <StickyActionBar>
        {#snippet start()}
            {#if provider}
                <AsyncButton
                    type="button"
                    formnovalidate
                    color="secondary"
                    click={testLogin}
                >
                    Test login
                </AsyncButton>
            {/if}
        {/snippet}
        {#if provider}
            <AsyncButton
                type="submit"
                color="primary"
                click={() => save(false)}
            >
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
            <AsyncButton
                type="submit"
                color="primary"
                click={() => save(false)}
            >
                Create provider
            </AsyncButton>
        {/if}
    </StickyActionBar>
</form>
