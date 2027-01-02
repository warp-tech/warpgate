<script lang="ts">
    import { api, type SecretBackend } from 'admin/lib/api'
    import Loadable from 'common/Loadable.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import {
        backendTypeLabel,
        type SecretBackendForm,
        secretBackendToForm,
    } from './common'
    import SecretBackendEditor from './SecretBackendEditor.svelte'
    import SecretBackendHealth from './SecretBackendHealth.svelte'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let backend = $state<SecretBackend | undefined>()
    let form = $state<SecretBackendForm | undefined>()
    setCurrentSidebarSubtitle(() => backend?.name)

    async function load() {
        backend = await api.getSecretBackend({ id: params.id })
        form = secretBackendToForm(backend)
    }
</script>

<Loadable promise={load()}>
    {#if backend && form}
        <div class="container-max-md">
            <div class="page-summary-bar">
                <div>
                    <h1>{backend.name}</h1>
                    <div class="text-muted">
                        {backendTypeLabel(backend.backendType)}
                        secret backend
                    </div>
                    <SecretBackendHealth {backend} />
                </div>
            </div>

            <SecretBackendEditor bind:form bind:backend />
        </div>
    {/if}
</Loadable>
