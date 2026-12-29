<script lang="ts">
    import { api } from 'admin/lib/api'
    import Loadable from 'common/Loadable.svelte'
    import {
        newSsoProviderForm,
        type SsoKind,
        type SsoProviderForm,
        ssoKindLabel,
    } from './common'
    import SsoProviderEditor from './SsoProviderEditor.svelte'

    interface Props {
        params: { kind: SsoKind }
    }

    let { params }: Props = $props()

    let form = $state<SsoProviderForm | undefined>()

    async function load() {
        const taken = (await api.getSsoProviders()).map(p => p.name)
        form = newSsoProviderForm(params.kind, taken)
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <div>
            <h1>add an SSO provider</h1>
            <div class="text-muted">{ssoKindLabel(params.kind)}</div>
        </div>
    </div>

    <Loadable promise={load()}>
        {#if form}
            <SsoProviderEditor bind:form />
        {/if}
    </Loadable>
</div>
