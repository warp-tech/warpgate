<script lang="ts">
    import { faSignOut } from '@fortawesome/free-solid-svg-icons'
    import {
        Button,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'

    import {
        controlPlaneOriginForRedirect,
        ssoLogout,
    } from 'common/controlPlane'
    import { api } from 'gateway/lib/api'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import Fa from 'svelte-fa'

    async function logout() {
        await api.logout()
        await reloadServerInfo()
        location.href = '/@warpgate'
    }

    function singleLogout() {
        ssoLogout(controlPlaneOriginForRedirect($serverInfo))
    }
</script>

{#if $serverInfo?.username}
    <div class="d-flex align-items-center">
        <a href="/@warpgate/#/profile">
            {$serverInfo.username}
        </a>
        {#if $serverInfo.authorizedViaTicket}
            <span class="ml-2">(ticket auth)</span>
        {/if}

        {#if $serverInfo.localLogoutDisabled}
            <Button
                color="link"
                onclick={singleLogout}
                title="Log out everywhere"
                size="sm"
                class="p-0 ms-2"
            >
                <Fa icon={faSignOut} fw />
            </Button>
        {:else if $serverInfo.authorizedViaSsoWithSingleLogout}
            <Dropdown>
                <DropdownToggle color="link" title="Log out options" size="sm">
                    <Fa icon={faSignOut} fw />
                </DropdownToggle>
                <DropdownMenu right={true}>
                    <DropdownItem onclick={logout}>
                        <Fa icon={faSignOut} fw />
                        Log out of Warpgate
                    </DropdownItem>
                    <DropdownItem onclick={singleLogout}>
                        <Fa icon={faSignOut} fw />
                        Log out everywhere
                    </DropdownItem>
                </DropdownMenu>
            </Dropdown>
        {:else}
            <Button
                color="link"
                onclick={logout}
                title="Log out"
                size="sm"
                class="p-0 ms-2"
            >
                <Fa icon={faSignOut} fw />
            </Button>
        {/if}
    </div>
{/if}
