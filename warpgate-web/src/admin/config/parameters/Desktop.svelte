<script lang="ts">
    import { Input } from '@sveltestrap/sveltestrap'
    import type { ParameterValues } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Section from 'admin/lib/Section.svelte'
    import ParametersForm from './ParametersForm.svelte'

    let parameters: ParameterValues | undefined = $state()
</script>

<ParametersForm
    title="RDP and VNC"
    fields={['desktopPasswordPromptEnabled']}
    bind:parameters
>
    {#snippet children(parameters)}
        <Section id="login" title="Login">
            <label
                for="desktopPasswordPromptEnabled"
                class="d-flex align-items-center"
            >
                <Input
                    id="desktopPasswordPromptEnabled"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.desktopPasswordPromptEnabled}
                />
                <div>Prompt for a password on-screen</div>
            </label>
            <HelpText>
                For clients without NLA, allow the connection and let the user
                type in their password on Warpgate's own hold screen.
            </HelpText>
        </Section>
    {/snippet}
</ParametersForm>
