<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { serverInfo } from 'gateway/lib/store'
</script>

{#if $serverInfo?.authorizationMode === 'external'}
    <Alert color="info">
        Target access is managed externally by the configured AuthZEN PDP (<code
            >authorization.mode: external</code
        >). Local access roles are ignored for target authorization; bastion
        admin permissions remain managed under <strong>Admin roles</strong>.
    </Alert>
{:else if $serverInfo?.authorizationMode === 'hybrid'}
    <Alert color="info">
        Hybrid authorization is enabled (<code>authorization.mode: hybrid</code
        >). Target access requires both a local access role and an allow
        decision from the configured AuthZEN PDP.
    </Alert>
{/if}
