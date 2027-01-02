<script lang="ts">
    import type { BackendType } from 'admin/lib/api'
    import {
        backendTypeLabel,
        newSecretBackendForm,
        type SecretBackendForm,
    } from './common'
    import SecretBackendEditor from './SecretBackendEditor.svelte'

    interface Props {
        params: { type: BackendType }
    }

    let { params }: Props = $props()

    let form = $state<SecretBackendForm | undefined>()
    // The component is reused when only the type in the URL changes
    $effect.pre(() => {
        form = newSecretBackendForm(params.type)
    })
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <div>
            <h1>add a secret backend</h1>
            <div class="text-muted">{backendTypeLabel(params.type)}</div>
        </div>
    </div>

    {#if form}
        <SecretBackendEditor bind:form />
    {/if}
</div>
