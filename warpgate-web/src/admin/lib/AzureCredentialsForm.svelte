<script lang="ts">
    import { FormGroup } from '@sveltestrap/sveltestrap'
    import type { AzureCredentials } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'

    interface Props {
        credentials: AzureCredentials
        id?: string
        // The API returns a stored client secret as blank
        secretRequired?: boolean
        secretPlaceholder?: string
        help?: string
    }

    let {
        credentials = $bindable(),
        id,
        secretRequired = false,
        secretPlaceholder = '********',
        help,
    }: Props = $props()

    // Each mode has different fields. A switch replaces the whole object
    function setMode(mode: string): void {
        if (mode === 'ServicePrincipal') {
            credentials = {
                mode,
                tenantId: '',
                clientId: '',
                clientSecret: '',
            }
        } else if (mode === 'WorkloadIdentity' || mode === 'DeveloperTools') {
            credentials = { mode }
        } else {
            credentials = { mode: 'ManagedIdentity' }
        }
    }
</script>

<FormGroup floating label="Credentials">
    <select
        {id}
        class="form-select"
        value={credentials.mode}
        onchange={e => setMode(e.currentTarget.value)}
    >
        <option value="ManagedIdentity">Managed identity</option>
        <option value="WorkloadIdentity">Workload identity (AKS)</option>
        <option value="ServicePrincipal">Service principal</option>
        <option value="DeveloperTools">Azure CLI (development)</option>
    </select>
</FormGroup>
{#if help}
    <HelpText>{help}</HelpText>
{/if}

{#if credentials.mode === 'ManagedIdentity'}
    {@const creds = credentials}
    <FormGroup floating label="Client ID (blank = system-assigned)">
        <input
            type="text"
            class="form-control"
            autocomplete="off"
            value={creds.clientId ?? ''}
            oninput={e => (creds.clientId = e.currentTarget.value || undefined)}
        >
    </FormGroup>
    <HelpText> Set this only for a user-assigned identity. </HelpText>
{:else if credentials.mode === 'WorkloadIdentity'}
    <HelpText>
        Taken from the pod environment: AZURE_TENANT_ID, AZURE_CLIENT_ID and
        AZURE_FEDERATED_TOKEN_FILE.
    </HelpText>
{:else if credentials.mode === 'ServicePrincipal'}
    {@const creds = credentials}
    <FormGroup floating label="Tenant ID">
        <input
            type="text"
            class="form-control"
            autocomplete="off"
            required
            bind:value={creds.tenantId}
        >
    </FormGroup>
    <FormGroup floating label="Client ID">
        <input
            type="text"
            class="form-control"
            autocomplete="off"
            required
            bind:value={creds.clientId}
        >
    </FormGroup>
    <FormGroup floating label="Client secret">
        <input
            type="password"
            class="form-control"
            autocomplete="off"
            required={secretRequired}
            placeholder={secretPlaceholder}
            bind:value={creds.clientSecret}
        >
    </FormGroup>
{:else}
    <HelpText>
        Uses the Azure CLI sign-in of the user running Warpgate. For development
        only.
    </HelpText>
{/if}
