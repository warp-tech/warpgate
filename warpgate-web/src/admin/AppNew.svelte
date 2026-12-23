<script lang="ts">
    import AuthBar from 'common/AuthBar.svelte'
    /**
     * Admin shell.
     */
    import Brand from 'common/Brand.svelte'
    import { canAccessAdmin, PORTAL_HOME } from 'common/landing'
    import Loadable from 'common/Loadable.svelte'
    import RequestsButton from 'common/RequestsButton.svelte'
    import ThemeSwitcher from 'common/ThemeSwitcher.svelte'
    import { SyncStatus } from 'gateway/lib/api'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import AppShell from 'shell/AppShell.svelte'
    import { get } from 'svelte/store'
    import Router, {
        link,
        router,
        type WrappedComponent,
    } from 'svelte-spa-router'
    import { wrap } from 'svelte-spa-router/wrap'
    import Callout from 'ui/Callout.svelte'
    import AnalyticsConsentModal from './AnalyticsConsentModal.svelte'
    import { crumbsFor } from './crumbs'
    import { adminPermissions } from './lib/store'

    let showAnalyticsModal = $state(false)
    $effect(() => {
        if (
            ($serverInfo?.shouldPromptAnalytics ?? false) &&
            $serverInfo?.adminPermissions?.configEdit
        ) {
            setTimeout(() => {
                showAnalyticsModal = true
            }, 1000)
        }
    })

    // Identical to App.svelte's init — the auth gate is shell-independent and
    // is not something this redesign changes.
    async function init() {
        await reloadServerInfo()
        if (!get(serverInfo)?.username) {
            const next = location.pathname + location.hash
            location.assign(
                `/@warpgate#/login?next=${encodeURIComponent(next)}`,
            )
            await new Promise(() => undefined)
        }
        // Signed in but not an administrator: asking them to sign in again
        // would only lead back here. `replace`, so Back does not either.
        if (!canAccessAdmin(get(serverInfo))) {
            location.replace(PORTAL_HOME)
            await new Promise(() => undefined)
        }
        if (get(serverInfo)?.needsMfaSetup) {
            location.assign('/@warpgate#/mfa-setup')
            await new Promise(() => undefined)
        }
    }

    const initPromise = init()

    /**
     * Every route is listed explicitly rather than delegating /config/* to a
     * sub-router.
     *
     * ORDER IS SIGNIFICANT. svelte-spa-router keeps these in declaration order
     * and returns the FIRST pattern that matches, so a `:param` route declared
     * above a literal sibling swallows it. `/config/targets/:id` sitting above
     * `/config/targets/create` made "create" an id, and the detail screen then
     * asked the API for a target whose UUID was the word "create" — which is
     * what `failed to parse "string_uuid": invalid character: found r at 1`
     * was. A 500 from the server for a button that should have opened a form.
     *
     * So: routes are grouped by family, and within a family every literal path
     * comes before any `:param` path. Keeping a family together is the point —
     * the bug arrived when `/config/targets/:id` was moved into a "migrated"
     * block at the top and its `create` siblings stayed behind.
     */
    const routes: Record<string, WrappedComponent> = {
        '/': wrap({
            asyncComponent: () => import('./screens/Overview.svelte'),
        }),

        // ---- sessions ----
        '/status/sessions': wrap({
            asyncComponent: () => import('./screens/Sessions.svelte'),
        }),
        '/status/sessions/:id': wrap({
            asyncComponent: () => import('./screens/Session.svelte'),
        }),
        '/status/recordings/:id': wrap({
            asyncComponent: () => import('./status/Recording.svelte'),
        }),

        // ---- status ----
        '/status/requests': wrap({
            asyncComponent: () => import('./status/Requests.svelte'),
        }),
        '/status/gitops': wrap({
            asyncComponent: () => import('./status/GitopsHistory.svelte'),
        }),
        '/status/login-protection': wrap({
            asyncComponent: () => import('./screens/LoginProtection.svelte'),
        }),
        '/status/network': wrap({
            asyncComponent: () => import('./status/NetworkStatus.svelte'),
        }),

        // ---- audit log ----
        '/log': wrap({
            asyncComponent: () => import('./screens/Log.svelte'),
        }),
        '/log/user/:id': wrap({
            asyncComponent: () => import('./screens/Log.svelte'),
            props: { filterKind: 'user' },
        }),
        '/log/access-role/:id': wrap({
            asyncComponent: () => import('./screens/Log.svelte'),
            props: { filterKind: 'access-role' },
        }),
        '/log/admin-role/:id': wrap({
            asyncComponent: () => import('./screens/Log.svelte'),
            props: { filterKind: 'admin-role' },
        }),

        // ---- targets ----
        '/config/targets': wrap({
            asyncComponent: () => import('./screens/Targets.svelte'),
        }),
        '/config/targets/create': wrap({
            asyncComponent: () =>
                import('./config/targets/ChooseTargetKind.svelte'),
        }),
        '/config/targets/create/:kind': wrap({
            asyncComponent: () =>
                import('./config/targets/CreateTarget.svelte'),
        }),
        '/config/targets/:id': wrap({
            asyncComponent: () =>
                import('./screens/target-detail/Target.svelte'),
        }),

        // ---- target groups ----
        '/config/target-groups': wrap({
            asyncComponent: () =>
                import('./config/target-groups/TargetGroups.svelte'),
        }),
        '/config/target-groups/create': wrap({
            asyncComponent: () =>
                import('./config/target-groups/CreateTargetGroup.svelte'),
        }),
        '/config/target-groups/:id': wrap({
            asyncComponent: () =>
                import('./config/target-groups/TargetGroup.svelte'),
        }),

        // ---- users ----
        '/config/users': wrap({
            asyncComponent: () => import('./screens/Users.svelte'),
        }),
        '/config/users/create': wrap({
            asyncComponent: () => import('./config/CreateUser.svelte'),
        }),
        '/config/users/:id': wrap({
            asyncComponent: () => import('./screens/user-detail/User.svelte'),
        }),

        // ---- access control ----
        '/config/access-control': wrap({
            asyncComponent: () =>
                import('./screens/access-control/AccessControl.svelte'),
        }),
        '/config/access-control/:tab': wrap({
            asyncComponent: () =>
                import('./screens/access-control/AccessControl.svelte'),
        }),
        // The two screens Access Control replaced: their links still land on it.
        '/config/account-access': wrap({
            asyncComponent: () =>
                import('./screens/access-control/AccessControl.svelte'),
        }),
        '/config/access-roles': wrap({
            asyncComponent: () =>
                import('./screens/access-control/AccessControl.svelte'),
            props: { defaultTab: 'groups' },
        }),
        // An access group's settings and members (a role).
        '/config/access-roles/create': wrap({
            asyncComponent: () => import('./config/CreateRole.svelte'),
        }),
        '/config/access-roles/:id': wrap({
            asyncComponent: () => import('./config/AccessRole.svelte'),
        }),

        // ---- admin roles ----
        '/config/admin-roles': wrap({
            asyncComponent: () => import('./config/AdminRoles.svelte'),
        }),
        '/config/admin-roles/create': wrap({
            asyncComponent: () => import('./config/CreateAdminRole.svelte'),
        }),
        '/config/admin-roles/:id': wrap({
            asyncComponent: () => import('./config/AdminRole.svelte'),
        }),

        // ---- tickets ----
        '/config/tickets': wrap({
            asyncComponent: () => import('./screens/tickets/Tickets.svelte'),
        }),
        '/config/tickets/create': wrap({
            asyncComponent: () =>
                import('./screens/tickets/CreateTicket.svelte'),
        }),

        // ---- LDAP ----
        '/config/ldap-servers': wrap({
            asyncComponent: () => import('./config/ldap/LdapServers.svelte'),
        }),
        '/config/ldap-servers/create': wrap({
            asyncComponent: () =>
                import('./config/ldap/CreateLdapServer.svelte'),
        }),
        '/config/ldap-servers/:id/users': wrap({
            asyncComponent: () =>
                import('./config/ldap/LdapUserBrowser.svelte'),
        }),
        '/config/ldap-servers/:id': wrap({
            asyncComponent: () => import('./config/ldap/LdapServer.svelte'),
        }),

        // ---- gitops ----
        '/config/gitops': wrap({
            asyncComponent: () => import('./config/GitopsSettings.svelte'),
        }),
        '/config/gitops/schema': wrap({
            asyncComponent: () => import('./config/GitopsSchema.svelte'),
        }),

        // ---- global config ----
        '/config/ssh': wrap({
            asyncComponent: () => import('./config/SSHKeys.svelte'),
        }),
        '/config/policies': wrap({
            asyncComponent: () => import('./config/Policies.svelte'),
        }),
        '/config/parameters': wrap({
            asyncComponent: () => import('./config/Parameters.svelte'),
        }),
        '/config/secret-backends': wrap({
            asyncComponent: () =>
                import('./config/secret-backends/SecretBackends.svelte'),
        }),
        '*': wrap({
            asyncComponent: () => import('common/NotFound.svelte'),
        }),
    }

    const path = $derived(router.location)
    const crumbs = $derived(crumbsFor(path))
</script>

<Loadable promise={initPromise}>
    <AppShell permissions={$adminPermissions} {path} {crumbs}>
        {#snippet brand(compact: boolean)}
            <a
                href="/@warpgate"
                class="wg-brand-link"
                aria-label="Warpgate home"
            >
                <Brand {compact} />
            </a>
        {/snippet}

        {#snippet trailing()}
            <RequestsButton collapsed />
            <ThemeSwitcher />
            <AuthBar />
        {/snippet}

        <!--
          Problems the server found in its configuration: a key with no effect,
          an external_host that does not match, credential-encryption trouble.
          Upstream shows them above every admin page and the redesign had lost
          them. Sent only to admins who can edit the configuration, and shown
          as text: upstream #2817 stopped rendering them as HTML.
        -->
        {#if $serverInfo?.configWarnings?.length}
            <Callout
                tone="warning"
                title="Issues found in the configuration"
                class="config-warnings"
            >
                <ul>
                    {#each $serverInfo.configWarnings as warning (warning)}
                        <li>{warning}</li>
                    {/each}
                </ul>
            </Callout>
        {/if}

        {#if $serverInfo?.gitopsSync?.status === SyncStatus.Failed}
            <Callout
                tone="danger"
                title="GitOps sync is failing"
                class="config-warnings"
            >
                {$serverInfo.gitopsSync.error?.split('\n')[0]}
                <a href="/status/gitops" use:link>Details</a>
            </Callout>
        {/if}

        <Router {routes} />
    </AppShell>
</Loadable>

{#if showAnalyticsModal}
    <AnalyticsConsentModal bind:isOpen={showAnalyticsModal} />
{/if}

<style>
    :global(.config-warnings) {
        margin-bottom: var(--wg-space-lg);
    }

    :global(.config-warnings) ul {
        margin: var(--wg-space-xs) 0 0;
        padding-left: var(--wg-space-lg);
    }

    .wg-brand-link {
        display: flex;
        align-items: center;
        min-width: 0;
    }

    .wg-brand-link:focus-visible {
        outline: var(--wg-focus-ring);
        outline-offset: var(--wg-focus-ring-offset);
        border-radius: var(--wg-radius-sm);
    }
</style>
