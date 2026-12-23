<script lang="ts">
    /**
     * A protocol name with its target-kind icon in front ("SSH", "RDP",
     * "PostgreSQL"…), on a wash of the protocol's colour. The caller renders
     * the text exactly as it did before; an unknown protocol gets neither.
     */
    import type { Snippet } from 'svelte'
    import Icon from 'ui/Icon.svelte'
    import { protocolColor, protocolIcon } from './targetKinds'

    interface Props {
        protocol: string
        class?: string
        children?: Snippet
    }

    let { protocol, class: className = '', children }: Props = $props()

    const icon = $derived(protocolIcon(protocol))
</script>

<span
    class="wg-protocol {className}"
    class:wg-protocol-known={icon}
    style:--proto={protocolColor(protocol)}
>
    {#if icon}
        <Icon path={icon} size={14} class="wg-protocol-icon" />
    {/if}
    {#if children}{@render children()}{:else}{protocol}{/if}
</span>

<style>
    .wg-protocol {
        display: inline-flex;
        align-items: center;
        gap: var(--wg-space-xs);
        white-space: nowrap;
    }

    .wg-protocol-known {
        padding: 2px var(--wg-space-sm) 2px var(--wg-badge-padding-x);
        border-radius: var(--wg-radius-badge);
        background: color-mix(in srgb, var(--proto) 13%, transparent);
        font: var(--wg-text-label-md);
    }

    .wg-protocol :global(.wg-protocol-icon) {
        color: var(--proto);
    }
</style>
