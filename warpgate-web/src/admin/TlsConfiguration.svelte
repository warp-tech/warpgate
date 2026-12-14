<script lang="ts">
    import { faFile } from '@fortawesome/free-regular-svg-icons'
    import { faCertificate } from '@fortawesome/free-solid-svg-icons'
    import { Button, FormGroup, Input, Tooltip } from '@sveltestrap/sveltestrap'
    import {
        type PostQuantumTargetProtocol,
        type Tls,
        TlsCryptoLevel,
        TlsMode,
    } from 'admin/lib/api'
    import PostQuantumOverride from 'admin/lib/PostQuantumOverride.svelte'
    import TlsCaModal from 'admin/TlsCaModal.svelte'
    import Fa, { FaLayers } from 'svelte-fa'

    interface Props {
        value: Tls
        class?: string
        // The target protocol. Only for target connections, which honour
        // Tls.cryptoLevel and Tls.ca
        protocol?: PostQuantumTargetProtocol
    }

    let {
        value = $bindable(),
        class: className = '',
        protocol,
    }: Props = $props()

    let caModalOpen = $state(false)
</script>

<div class="wrapper-container">
    <div class="d-flex gap-3 {className} wrapper">
        <FormGroup floating label="TLS mode" class="w-100">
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
        {#if value.mode !== TlsMode.Disabled}
            {#if protocol}
                <FormGroup floating label="Crypto level" class="w-100">
                    <select bind:value={value.cryptoLevel} class="form-control">
                        <option value={TlsCryptoLevel.Normal}>Normal</option>
                        <option value={TlsCryptoLevel.PostQuantumOnly}>
                            Post-quantum key exchange only
                        </option>
                    </select>
                </FormGroup>
            {/if}
            <div class="d-flex align-items-center mb-3 text-nowrap">
                <Input
                    type="switch"
                    label="Verify certificate"
                    bind:checked={value.verify}
                />
            </div>
            {#snippet label()}
                {#if value.ca}
                    Edit custom CA certificate
                {:else}
                    Add custom CA certificate
                {/if}
            {/snippet}
            <Button
                class="d-flex align-items-center justify-content-center gap-2 mb-3 {protocol &&
                value.verify
                    ? ''
                    : 'invisible'}"
                id="certificate-edit"
                color="secondary"
                on:click={() => (caModalOpen = true)}
            >
                <FaLayers>
                    <Fa icon={faFile} />
                    <Fa
                        icon={faCertificate}
                        scale="0.75"
                        class={value.ca ? 'text-warning' : ''}
                        translateX="0.3"
                        translateY="0.4"
                    />
                </FaLayers>
                <div class="ca-button-label">
                    {@render label()}
                </div>
            </Button>
            <Tooltip target="certificate-edit"> {@render label()} </Tooltip>
        {/if}
    </div>
</div>

{#if protocol}
    <TlsCaModal bind:isOpen={caModalOpen} bind:value={value.ca} />
    <PostQuantumOverride {protocol} />
{/if}

<style lang="scss">
    .wrapper-container {
        container-type: inline-size;
    }

    .ca-button-label {
        display: none;
    }

    @container (max-width: 576px) {
        .wrapper {
            flex-direction: column;
            gap: 0 !important;

            .ca-button-label {
                display: block;
            }
        }
    }
</style>
