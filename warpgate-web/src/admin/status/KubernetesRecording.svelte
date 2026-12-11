<script lang="ts">
    import type { Recording } from 'admin/lib/api'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import { stringifyError } from 'common/errors'
    import { onMount } from 'svelte'
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import KubernetesExchange from './KubernetesExchange.svelte'
    import { type Exchange, loadExchanges } from './kubernetesRecording'

    interface Props {
        recording: Recording
    }

    let { recording }: Props = $props()

    const PAGE_SIZE = 200

    let exchanges: Exchange[] | null = $state(null)
    let error: string | null = $state(null)
    let shown = $state(PAGE_SIZE)

    onMount(async () => {
        try {
            exchanges = await loadExchanges(recording)
        } catch (e) {
            error = await stringifyError(e)
        }
    })
</script>

{#if error}
    <Callout tone="danger" title="Could not load the recording">
        {error}
    </Callout>
{:else if !exchanges}
    <DelayedSpinner />
{:else}
    {#each exchanges.slice(0, shown) as exchange (exchange)}
        <KubernetesExchange {exchange} />
    {/each}
    {#if shown < exchanges.length}
        <Button variant="ghost" onclick={() => (shown += PAGE_SIZE)}>
            Show more
        </Button>
    {/if}
{/if}
