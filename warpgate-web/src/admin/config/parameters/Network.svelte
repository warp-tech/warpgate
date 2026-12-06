<script lang="ts">
    import { Input } from '@sveltestrap/sveltestrap'
    import type { ParameterValues } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Section from 'admin/lib/Section.svelte'
    import RateLimitInput from 'common/RateLimitInput.svelte'
    import ParametersForm from './ParametersForm.svelte'

    let parameters: ParameterValues | undefined = $state()
</script>

<ParametersForm title="network" bind:parameters>
    {#snippet children(parameters, refreshValidity)}
        <Section id="bandwidth-limit" title="Global bandwidth limit">
            <RateLimitInput
                id="rateLimitBytesPerSecond"
                bind:value={parameters.rateLimitBytesPerSecond}
                change={refreshValidity}
            />
        </Section>

        <Section id="rdp-graphics" title="Remote desktop">
            <label
                for="rdpGraphicsPipeline"
                class="d-flex align-items-center mb-2"
            >
                <Input
                    id="rdpGraphicsPipeline"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.rdpGraphicsPipeline}
                />
                <div>Use the graphics pipeline for RDP clients</div>
            </label>
            <HelpText>
                Sends the screen with RemoteFX Progressive to clients that
                support it, such as the Windows App on phones. It uses much less
                bandwidth than bitmap updates and keeps the session responsive
                on slow and mobile connections, at the cost of more CPU on the
                Warpgate server.
            </HelpText>
        </Section>
    {/snippet}
</ParametersForm>
