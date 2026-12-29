<script lang="ts">
    import { Badge } from '@sveltestrap/sveltestrap'
    import NavListItem from 'common/NavListItem.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { TARGET_KIND_LABELS } from 'common/targetKinds'
    import { TargetKind } from 'gateway/lib/api'

    const kinds: {
        value: TargetKind
        description: string
        experimental?: boolean
    }[] = [
        {
            value: TargetKind.Ssh,
            description: 'Expose access to shell, SFTP and port forwarding',
        },
        {
            value: TargetKind.Http,
            description: 'Warpgate will act as a reverse proxy',
        },
        {
            value: TargetKind.MySql,
            description: 'Expose access to a MySQL database server',
        },
        {
            value: TargetKind.Postgres,
            description: 'Expose access to a PostgreSQL database server',
        },
        {
            value: TargetKind.Kubernetes,
            description:
                'Expose Kubernetes API protocol for tools like kubectl',
        },
        {
            value: TargetKind.Vnc,
            description: 'Expose access to a remote desktop',
        },
        {
            value: TargetKind.Rdp,
            description: 'Expose access to a Windows remote desktop',
        },
        {
            value: TargetKind.Tcp,
            description:
                'Expose a TCP port through SSH port forwarding and SOCKS',
            experimental: true,
        },
    ]
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>add a target</h1>
    </div>

    <OnboardingHint>
        Choose the type of the service on your network that you want to expose
        through Warpgate
    </OnboardingHint>

    <div class="narrow-page">
        {#each kinds as kind (kind.value)}
            <NavListItem
                title={TARGET_KIND_LABELS[kind.value]}
                description={kind.description}
                href={`/manage/targets/create/${kind.value}`}
            >
                {#snippet addonSnippet()}
                    {#if kind.experimental}
                        <Badge color="warning">Experimental</Badge>
                    {/if}
                {/snippet}
            </NavListItem>
        {/each}
    </div>
</div>
