<script lang="ts">
    import { faArrowRight, faCog } from '@fortawesome/free-solid-svg-icons'
    import { Button } from '@sveltestrap/sveltestrap'
    import { hasAdminAccess } from 'admin/lib/store'
    import AuthBar from 'common/AuthBar.svelte'
    import BannerModal from 'common/BannerModal.svelte'
    import Brand from 'common/Brand.svelte'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import Loadable from 'common/Loadable.svelte'
    import RequestsButton from 'common/RequestsButton.svelte'
    import ThemeSwitcher from 'common/ThemeSwitcher.svelte'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import { get } from 'svelte/store'
    import Fa from 'svelte-fa'
    import Router, { push, type RouteDetail } from 'svelte-spa-router'
    import { wrap } from 'svelte-spa-router/wrap'
    import { type AuthStateResponseInternal, api } from './lib/api'

    let redirecting = $state(false)
    let serverInfoPromise = reloadServerInfo()
    let webAuthRequests: AuthStateResponseInternal[] = $state([])
    let doNotShowAuthRequests = $state(false)
    let wide = $state(false)

    async function init() {
        await serverInfoPromise
    }

    function onPageResume() {
        redirecting = false
    }

    async function reloadWebAuthRequests() {
        webAuthRequests = await api.getWebAuthRequests()
    }

    async function requireLogin(detail: RouteDetail) {
        await serverInfoPromise
        if (!get(serverInfo)?.username) {
            let url = `${location.pathname}#${detail.location}`
            if (detail.querystring) {
                url += `?${detail.querystring}`
            }
            push(`/login?next=${encodeURIComponent(url)}`)
            return false
        }
        if (
            get(serverInfo)?.needsMfaSetup &&
            detail.location !== '/mfa-setup'
        ) {
            push('/mfa-setup')
            return false
        }
        return true
    }

    async function requireMfaSetupPending(detail: RouteDetail) {
        if (!(await requireLogin(detail))) {
            return false
        }
        if (!get(serverInfo)?.needsMfaSetup) {
            push('/')
            return false
        }
        return true
    }

    const routes = {
        '/': wrap({
            asyncComponent: () => import('./TargetList.svelte'),
            userData: {
                wide: true,
            },
            props: {
                'on:navigation': () => (redirecting = true),
            },
            conditions: [requireLogin],
        }),
        '/profile': wrap({
            asyncComponent: () => import('./Profile.svelte'),
            conditions: [requireLogin],
        }),
        '/profile/api-tokens': wrap({
            asyncComponent: () => import('./ProfileApiTokens.svelte'),
            conditions: [requireLogin],
        }),
        '/profile/credentials': wrap({
            asyncComponent: () => import('./ProfileCredentials.svelte'),
            conditions: [requireLogin],
        }),
        '/authorize-terminal': wrap({
            asyncComponent: () => import('./AuthorizeTerminal.svelte'),
            conditions: [requireLogin],
            userData: {
                doNotShowAuthRequests: true,
            },
        }),
        '/ticket-requests': wrap({
            asyncComponent: () => import('./TicketRequests.svelte'),
            conditions: [requireLogin],
        }),
        '/mfa-setup': wrap({
            asyncComponent: () => import('./MfaSetup.svelte'),
            conditions: [requireMfaSetupPending],
        }),
        '/login': wrap({
            asyncComponent: () => import('./Login.svelte'),
        }),
        '/login/:stateId': wrap({
            asyncComponent: () => import('./OutOfBandAuth.svelte'),
            conditions: [requireLogin],
            userData: {
                doNotShowAuthRequests: true,
            },
        }),
    }

    const initPromise = init()
    let socket: WebSocket | null = null

    $effect(() => {
        $serverInfo?.username // trigger effect on username change
        try {
            socket?.close()
        } catch {
            // ignore
        }
        socket = null
        if ($serverInfo?.username) {
            socket = new WebSocket(
                `wss://${location.host}/@warpgate/api/auth/web-auth-requests/stream`,
            )
            socket.addEventListener('message', () => {
                reloadWebAuthRequests()
            })
            reloadWebAuthRequests()
        }
    })

    function onRouteLoaded(detail: RouteDetail) {
        const userData = detail.userData as
            | { doNotShowAuthRequests?: boolean; wide?: boolean }
            | undefined
        doNotShowAuthRequests = !!userData?.doNotShowAuthRequests
        wide = !!userData?.wide
    }
</script>

<svelte:window on:pageshow={onPageResume} />

<BannerModal banner={$serverInfo?.banner ?? ''} />

<div class="page" class:container={!wide} class:container-lg={wide}>
    <Loadable promise={initPromise}>
        {#if redirecting}
            <DelayedSpinner />
        {:else}
            <div class="d-flex align-items-center mt-5 mb-5">
                <a class="logo" href="/@warpgate">
                    <Brand />
                </a>

                <div class="ms-auto d-flex align-items-center">
                    {#if $hasAdminAccess && !$serverInfo?.needsMfaSetup}
                        <a
                            href="/@warpgate/admin"
                            class="btn btn-warning btn-sm d-flex align-items-center gap-1 me-3"
                        >
                            <Fa icon={faCog} class="mx-1" />
                            <span class="me-1">Admin</span>
                        </a>
                    {/if}

                    <AuthBar />
                </div>
            </div>

            {#if !doNotShowAuthRequests && !$serverInfo?.needsMfaSetup}
                <RequestsButton class="mb-4" />

                {#each webAuthRequests as authRequest (authRequest.id)}
                    <Button
                        color="success"
                        class="mb-4 d-flex align-items-center w-100 text-start"
                        on:click={() => {
                            push(`/login/${authRequest.id}`)
                        }}
                    >
                        <div>
                            <strong class="d-block">
                                {authRequest.protocol}
                                authentication request
                            </strong>
                            {#if authRequest.address}
                                <small> From {authRequest.address} </small>
                            {/if}
                        </div>
                        <Fa class="ms-auto" icon={faArrowRight} />
                    </Button>
                {/each}
            {/if}

            <main>
                <Router {routes} {onRouteLoaded} />
            </main>

            <footer class="mt-5">
                {#if $serverInfo?.version}
                    <span class="ms-3 me-auto">
                        {$serverInfo.version}
                    </span>
                {:else}
                    <div class="me-auto"></div>
                {/if}
                <ThemeSwitcher />
            </footer>
        {/if}
    </Loadable>
</div>

<style lang="scss">
    .page {
        min-height: 100vh;

        display: flex;
        flex-direction: column;
    }

    .container {
        width: 600px;
        max-width: 100vw;
    }

    main {
        flex: 1 0 auto;
        position: relative;

        display: flex;
        flex-direction: column;
    }
</style>
