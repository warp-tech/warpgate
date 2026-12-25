<script lang="ts">
    import { FormGroup } from '@sveltestrap/sveltestrap'
    import type { TargetOptionsTargetTcpOptions } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import DurationInput from 'common/DurationInput.svelte'

    interface Props {
        options: TargetOptionsTargetTcpOptions
    }

    let { options = $bindable() }: Props = $props()
</script>

<Section title="Connection" id="connection">
    <div class="row">
        <div class="col-8">
            <FormGroup floating label="Target host">
                <input class="form-control" bind:value={options.host} required>
            </FormGroup>
        </div>
        <div class="col-4">
            <FormGroup floating label="Target port">
                <input
                    class="form-control"
                    type="number"
                    bind:value={options.port}
                    min="1"
                    max="65535"
                    step="1"
                    required
                >
            </FormGroup>
        </div>
    </div>
    <DurationInput
        label="Inactivity timeout"
        seconds={options.inactivityTimeoutSeconds}
        onChange={v => (options.inactivityTimeoutSeconds = v)}
        class="mb-1"
    />
</Section>
