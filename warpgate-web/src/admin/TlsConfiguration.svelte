<script lang="ts">
    import { FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        type PostQuantumTargetProtocol,
        type Tls,
        TlsCryptoLevel,
        TlsMode,
    } from 'admin/lib/api'
    import PostQuantumOverride from 'admin/lib/PostQuantumOverride.svelte'

    interface Props {
        value: Tls
        class?: string
        // The target protocol. Only for connections that honour
        // Tls.cryptoLevel
        protocol?: PostQuantumTargetProtocol
    }

    let {
        value = $bindable(),
        class: className = '',
        protocol,
    }: Props = $props()
</script>

<div class="row align-items-center {className}">
    <div class="col">
        <FormGroup floating label="TLS mode">
            <select
                bind:value={value.mode}
                class="form-control"
                onchange={e => {
                    // disable PQ when TLS is disabled
                    if (e.currentTarget.value === TlsMode.Disabled) {
                        value.cryptoLevel = TlsCryptoLevel.Normal
                    }
                }}
            >
                <option value={TlsMode.Required}>Required</option>
                <option value={TlsMode.Preferred}>Preferred</option>
                <option value={TlsMode.Disabled}>Disabled</option>
            </select>
        </FormGroup>
    </div>
    {#if value.mode !== TlsMode.Disabled}
        {#if protocol}
            <div class="col">
                <FormGroup floating label="Crypto level">
                    <select bind:value={value.cryptoLevel} class="form-control">
                        <option value={TlsCryptoLevel.Normal}>Normal</option>
                        <option value={TlsCryptoLevel.PostQuantumOnly}>
                            Post-quantum key exchange only
                        </option>
                    </select>
                </FormGroup>
            </div>
        {/if}
        <div class="col mb-3">
            <Input
                class="ms-3"
                type="switch"
                label="Verify certificate"
                bind:checked={value.verify}
            />
        </div>
    {/if}
</div>
{#if protocol}
    <PostQuantumOverride {protocol} />
{/if}
