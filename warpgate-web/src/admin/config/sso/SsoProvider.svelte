<script lang="ts">
    import {
        Button,
        Modal,
        ModalBody,
        ModalFooter,
        ModalHeader,
    } from '@sveltestrap/sveltestrap'
    import { api, type SsoProvider } from 'admin/lib/api'
    import Loadable from 'common/Loadable.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import { api as gatewayApi, type SsoTestResult } from 'gateway/lib/api'
    import {
        type SsoProviderForm,
        ssoKindLabel,
        ssoProviderToForm,
    } from './common'
    import SsoProviderEditor from './SsoProviderEditor.svelte'
    import SsoTestResultView from './SsoTestResult.svelte'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let provider = $state<SsoProvider | undefined>()
    let form = $state<SsoProviderForm | undefined>()
    let testResult = $state<SsoTestResult | undefined>()
    setCurrentSidebarSubtitle(() => provider?.name)

    async function load() {
        provider = await api.getSsoProviderConfig({ id: params.id })
        form = ssoProviderToForm(provider)
        // There is a result only right after a test login returned here
        const result = await gatewayApi
            .takeSsoTestResult()
            .catch(() => undefined)
        if (result?.provider === provider.name) {
            testResult = result
        }
    }
</script>

<Loadable promise={load()}>
    {#if provider && form}
        <div class="container-max-md">
            <div class="page-summary-bar">
                <div>
                    <h1>{provider.label ?? provider.name}</h1>
                    <div class="text-muted">
                        {ssoKindLabel(provider.provider.type)}
                        SSO provider
                    </div>
                </div>
            </div>

            <SsoProviderEditor bind:form bind:provider />
        </div>

        {#if testResult}
            {const close = () => (testResult = undefined)}
            <Modal isOpen toggle={close} size="lg" scrollable>
                <ModalHeader>Test login result</ModalHeader>
                <ModalBody>
                    <SsoTestResultView result={testResult} />
                </ModalBody>
                <ModalFooter>
                    <Button
                        color="secondary"
                        class="modal-button"
                        onclick={close}
                    >
                        Close
                    </Button>
                </ModalFooter>
            </Modal>
        {/if}
    {/if}
</Loadable>
