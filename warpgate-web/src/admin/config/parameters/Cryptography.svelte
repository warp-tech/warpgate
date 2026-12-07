<script lang="ts">
    import type { ParameterValues } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import ParametersForm from './ParametersForm.svelte'
    import PostQuantumPolicy from './PostQuantumPolicy.svelte'
    import PostQuantumServices from './PostQuantumServices.svelte'

    let parameters: ParameterValues | undefined = $state()
</script>

<ParametersForm
    title="cryptography"
    fields={[
        'postQuantumOnlyClients',
        'postQuantumOnlyTargets',
        'postQuantumOnlyServices',
    ]}
    bind:parameters
>
    {#snippet children(parameters)}
        <Section id="post-quantum" title="Post-quantum crypto enforcement">
            <p>
                Warpgate can enforce strict PQ-only cryptography separately in
                any of these directions:
            </p>
            <PostQuantumPolicy
                bind:clients={parameters.postQuantumOnlyClients}
                bind:targets={parameters.postQuantumOnlyTargets}
                sshPostQuantumHostKey={parameters.sshPostQuantumHostKeyEnabled}
            />
            <PostQuantumServices
                bind:services={parameters.postQuantumOnlyServices}
            />
        </Section>
    {/snippet}
</ParametersForm>
