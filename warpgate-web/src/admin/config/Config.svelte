<script lang="ts">
    import Redirect from 'common/Redirect.svelte'
    import { useSidebar } from 'common/sidebarState.svelte'
    import Router from 'svelte-spa-router'
    import { wrap } from 'svelte-spa-router/wrap'

    const routes = {
        '/parameters': wrap({
            component: Redirect,
            props: { to: '/config/parameters/auth' },
        }),
        '/parameters/auth': wrap({
            asyncComponent: () => import('./parameters/Auth.svelte'),
        }),
        '/parameters/login-protection': wrap({
            asyncComponent: () => import('./parameters/LoginProtection.svelte'),
        }),
        '/parameters/ui': wrap({
            asyncComponent: () => import('./parameters/Ui.svelte'),
        }),
        '/parameters/network': wrap({
            asyncComponent: () => import('./parameters/Network.svelte'),
        }),
        '/parameters/cryptography': wrap({
            asyncComponent: () => import('./parameters/Cryptography.svelte'),
        }),
        '/parameters/ssh': wrap({
            asyncComponent: () => import('./parameters/Ssh.svelte'),
        }),
        '/parameters/desktop': wrap({
            asyncComponent: () => import('./parameters/Desktop.svelte'),
        }),
        '/parameters/session-approvals': wrap({
            asyncComponent: () =>
                import('./parameters/SessionApprovals.svelte'),
        }),
        '/parameters/recordings': wrap({
            asyncComponent: () => import('./parameters/Recordings.svelte'),
        }),
        '/parameters/installation-counter': wrap({
            asyncComponent: () =>
                import('./parameters/InstallationCounter.svelte'),
        }),
        '/gitops': wrap({
            asyncComponent: () => import('./GitopsSettings.svelte'),
        }),
        '/gitops/schema': wrap({
            asyncComponent: () => import('./GitopsSchema.svelte'),
        }),
        '/ldap-servers': wrap({
            asyncComponent: () => import('./ldap/LdapServers.svelte'),
        }),
        '/ldap-servers/create': wrap({
            asyncComponent: () => import('./ldap/CreateLdapServer.svelte'),
        }),
        '/ldap-servers/:id': wrap({
            asyncComponent: () => import('./ldap/LdapServer.svelte'),
        }),
        '/ldap-servers/:id/users': wrap({
            asyncComponent: () => import('./ldap/LdapUserBrowser.svelte'),
        }),
        '/sso-providers': wrap({
            asyncComponent: () => import('./sso/SsoProviders.svelte'),
        }),
        '/sso-providers/create': wrap({
            asyncComponent: () => import('./sso/ChooseSsoProviderKind.svelte'),
        }),
        '/sso-providers/create/:kind': wrap({
            asyncComponent: () => import('./sso/CreateSsoProvider.svelte'),
        }),
        '/sso-providers/:id': wrap({
            asyncComponent: () => import('./sso/SsoProvider.svelte'),
        }),
        '/secret-backends': wrap({
            asyncComponent: () =>
                import('./secret-backends/SecretBackends.svelte'),
        }),
        '/secret-backends/create': wrap({
            asyncComponent: () =>
                import('./secret-backends/ChooseSecretBackendType.svelte'),
        }),
        '/secret-backends/create/:type': wrap({
            asyncComponent: () =>
                import('./secret-backends/CreateSecretBackend.svelte'),
        }),
        '/secret-backends/:id': wrap({
            asyncComponent: () =>
                import('./secret-backends/SecretBackend.svelte'),
        }),
    }

    useSidebar(() => [
        {
            title: 'UI',
            href: '/config/parameters/ui',
        },
        {
            title: 'Recordings',
            href: '/config/parameters/recordings',
        },
        { separator: true },
        {
            title: 'Authentication',
            href: '/config/parameters/auth',
        },
        {
            title: 'Session approvals',
            href: '/config/parameters/session-approvals',
        },
        {
            title: 'Login protection',
            href: '/config/parameters/login-protection',
        },
        {
            title: 'Cryptography',
            href: '/config/parameters/cryptography',
        },
        { separator: true },
        {
            title: 'SSH',
            href: '/config/parameters/ssh',
        },
        {
            title: 'RDP and VNC',
            href: '/config/parameters/desktop',
        },
        { separator: true },
        {
            title: 'SSO providers',
            href: '/config/sso-providers',
        },
        {
            title: 'GitOps',
            href: '/config/gitops',
        },
        {
            title: 'Secret backends',
            href: '/config/secret-backends',
        },
        {
            title: 'LDAP servers',
            href: '/config/ldap-servers',
        },
        { separator: true },
        {
            title: 'Network',
            href: '/config/parameters/network',
        },
        {
            title: 'Installation counter',
            href: '/config/parameters/installation-counter',
        },
    ])
</script>

<Router {routes} prefix="/config" />
