<script lang="ts">
    import { FormGroup } from '@sveltestrap/sveltestrap'
    import type {
        SecretBackendSummary,
        SSHTargetAuthSshTargetCertificateAuth,
    } from 'admin/lib/api'
    import { loadSecretBackends } from 'common/SecretRefInput.svelte'

    interface Props {
        auth: SSHTargetAuthSshTargetCertificateAuth
    }

    let { auth = $bindable() }: Props = $props()

    let backends = $state<SecretBackendSummary[]>([])
    loadSecretBackends().then(list => {
        backends = list
    })

    auth.backend ??= ''
    auth.mount ??= 'ssh'

    // A Key Vault signs with one of its keys; there is no engine or role.
    let keyVault = $derived(
        backends.find(b => b.name === auth.backend)?.backendType ===
            'azurekeyvault',
    )
</script>

<div class="row">
    <div class="col">
        <FormGroup floating label="Secret backend">
            <select class="form-control" bind:value={auth.backend} required>
                <option value="" disabled>Select a backend</option>
                {#each backends as backend (backend.id)}
                    <option value={backend.name}>{backend.name}</option>
                {/each}
            </select>
        </FormGroup>
    </div>
    {#if keyVault}
        <div class="col">
            <FormGroup floating label="Key Vault key">
                <input class="form-control" bind:value={auth.role} required>
            </FormGroup>
        </div>
    {:else}
        <div class="col">
            <FormGroup floating label="SSH engine mount">
                <input class="form-control" bind:value={auth.mount} required>
            </FormGroup>
        </div>
        <div class="col">
            <FormGroup floating label="Signing role">
                <input class="form-control" bind:value={auth.role} required>
            </FormGroup>
        </div>
    {/if}
</div>
