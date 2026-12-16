<script lang="ts">
    import { FormGroup } from '@sveltestrap/sveltestrap'
    import type {
        BackendItem,
        SecretBackendSummary,
        SSHTargetAuthSshTargetCertificateAuth,
    } from 'admin/lib/api'
    import {
        listUsableItems,
        loadSecretBackends,
    } from 'common/SecretRefInput.svelte'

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

    // What the chosen backend would sign with: refreshed when the backend
    // changes, and empty (plain text fields) if it can't be listed.
    let items = $state<BackendItem[]>([])
    let listError = $state<string>()
    $effect(() => {
        const id = backends.find(b => b.name === auth.backend)?.id
        items = []
        listError = undefined
        if (!id) {
            return
        }
        let wanted = true
        listUsableItems(id).then(r => {
            if (wanted) {
                items = r.items
                listError = r.error
            }
        })
        return () => {
            wanted = false
        }
    })

    // A role is listed as `mount/sign/role`
    let signingRoles = $derived(
        items
            .filter(i => i.kind === 'ssh_role')
            .map(i => i.name.split('/sign/'))
            .filter((p): p is [string, string] => p.length === 2),
    )
    let mounts = $derived([...new Set(signingRoles.map(([m]) => m))])
    let roles = $derived(
        signingRoles.filter(([m]) => m === auth.mount).map(([, r]) => r),
    )
    let keys = $derived(items.filter(i => i.kind === 'key').map(i => i.name))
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
                <input
                    class="form-control"
                    list="signing-keys"
                    bind:value={auth.role}
                    required
                >
                <datalist id="signing-keys">
                    {#each keys as k (k)}
                        <option value={k}></option>
                    {/each}
                </datalist>
            </FormGroup>
        </div>
    {:else}
        <div class="col">
            <FormGroup floating label="SSH engine mount">
                <input
                    class="form-control"
                    list="signing-mounts"
                    bind:value={auth.mount}
                    required
                >
                <datalist id="signing-mounts">
                    {#each mounts as m (m)}
                        <option value={m}></option>
                    {/each}
                </datalist>
            </FormGroup>
        </div>
        <div class="col">
            <FormGroup floating label="Signing role">
                <input
                    class="form-control"
                    list="signing-roles"
                    bind:value={auth.role}
                    required
                >
                <datalist id="signing-roles">
                    {#each roles as r (r)}
                        <option value={r}></option>
                    {/each}
                </datalist>
            </FormGroup>
        </div>
    {/if}
</div>
{#if listError}
    <div class="form-text text-warning mb-3">
        Couldn't list keys: {listError}
    </div>
{/if}
