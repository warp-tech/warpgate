<script lang="ts">
    import InfoBox from 'common/InfoBox.svelte'
    import NavListItem from 'common/NavListItem.svelte'
    import { serverInfo } from 'gateway/lib/store'
</script>

<div class="page-summary-bar">
    {#if $serverInfo}
        <h1>{$serverInfo.username}</h1>
    {/if}
</div>

{#if $serverInfo?.allowUserApiTokens}
    <NavListItem
        title="API tokens"
        description="Manage your API tokens"
        href="/profile/api-tokens"
    />
{:else if $serverInfo}
    <InfoBox>User API tokens have been disabled by your administrator.</InfoBox>
{/if}

{#if $serverInfo}
    {#if $serverInfo.ownCredentialManagementAllowed}
        <NavListItem
            title="Credentials"
            description="Manage your passwords and keys"
            href="/profile/credentials"
        />
    {/if}
{/if}

{#if $serverInfo?.ticketSelfServiceEnabled}
    <NavListItem
        title="Ticket requests"
        description="Request and manage self-service access tickets"
        href="/ticket-requests"
    />
{/if}
