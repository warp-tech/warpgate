<script lang="ts">
    /** A mark beside an object in a list that GitOps manages. */
    import { faBriefcase } from '@fortawesome/free-solid-svg-icons'
    import type { Provider } from 'admin/lib/api'
    import Fa from 'svelte-fa'
    import Tooltip from 'ui/Tooltip.svelte'

    interface Props {
        provider?: Provider
        class?: string
    }

    let { provider, class: className = '' }: Props = $props()

    let label = $derived(provider ? `Managed by ${provider.label}` : '')
</script>

{#if provider}
    <Tooltip text={label} delay={500} class={className}>
        <span role="img" aria-label={label}>
            <Fa icon={faBriefcase} fw class="text-secondary" />
        </span>
    </Tooltip>
{/if}
