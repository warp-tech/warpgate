<script lang="ts">
    import { api, type PostQuantumTargetProtocol } from 'admin/lib/api'
    import InfoBox from 'common/InfoBox.svelte'
    import { TARGET_KIND_LABELS } from 'common/targetKinds'
    import { link } from 'svelte-spa-router'

    interface Props {
        protocol: PostQuantumTargetProtocol
    }

    let { protocol }: Props = $props()

    let overridden = $state(false)

    api.getParameters({})
        .then(parameters => {
            overridden = parameters.postQuantumOnlyTargets.includes(protocol)
        })
        // No note if the policy can't be read
        .catch(() => undefined)
</script>

{#if overridden}
    <InfoBox variant="warning">
        Overridden by the
        <a href="/config/parameters/cryptography" use:link
            >post-quantum policy</a
        >
        for {TARGET_KIND_LABELS[protocol]} to always require a post-quantum key
        exchange.
    </InfoBox>
{/if}
