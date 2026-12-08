<script lang="ts">
    import { PostQuantumService } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import { withMember } from 'common/helpers'

    interface Props {
        services: PostQuantumService[]
    }

    let { services = $bindable() }: Props = $props()

    const SERVICE_LABELS: Record<PostQuantumService, string> = {
        [PostQuantumService.Ldap]: 'LDAP',
        [PostQuantumService.Sso]: 'SSO providers',
        [PostQuantumService.SecretBackends]: 'Secret backends',
        [PostQuantumService.RecordingStorage]: 'Recording storage',
        [PostQuantumService.Aws]: 'AWS APIs',
        [PostQuantumService.Gitops]: 'GitOps',
        [PostQuantumService.Analytics]: 'Analytics',
    }
</script>

<table class="table table-sm align-middle w-auto mb-2">
    <thead>
        <tr>
            <th scope="col" class="fw-normal text-body-secondary pe-5">
                Service
            </th>
            <th scope="col" class="fw-normal text-body-secondary">
                Warpgate &rarr; Service
            </th>
        </tr>
    </thead>
    <tbody>
        {#each Object.values(PostQuantumService) as service (service)}
            {@const label = SERVICE_LABELS[service]}
            <tr>
                <th scope="row" class="fw-normal pe-5">{label}</th>
                <td>
                    <div class="form-check form-switch mb-0">
                        <input
                            type="checkbox"
                            class="form-check-input"
                            aria-label="Require post-quantum key exchange to {label}"
                            checked={services.includes(service)}
                            onchange={e => {
                                services = withMember(
                                    services,
                                    service,
                                    e.currentTarget.checked,
                                )
                            }}
                        >
                    </div>
                </td>
            </tr>
        {/each}
    </tbody>
</table>

<HelpText>
    Warpgate's connection to its own database is not covered. A login that
    depends on an LDAP or SSO provider without post-quantum support stops
    working.
</HelpText>
