<script lang="ts">
    import HelpText from 'admin/lib/HelpText.svelte'
    import type { SsoKind } from './common'

    interface Props {
        kind: SsoKind
    }

    let { kind }: Props = $props()
</script>

<HelpText class="mb-4">
    {#if kind === 'google'}
        Create an OAuth client ID of type "Web application" under
        <a
            href="https://console.cloud.google.com/apis/credentials"
            target="_blank"
            rel="noopener noreferrer"
        >
            Google Cloud → Credentials
        </a>
    {:else if kind === 'azure'}
        Register an application under
        <a
            href="https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade"
            target="_blank"
            rel="noopener noreferrer"
        >
            Entra → App registrations
        </a>
        with a "Web" redirect URI and a client secret.
    {:else if kind === 'apple'}
        Create a Services ID and a key with "Sign in with Apple" under
        <a
            href="https://developer.apple.com/account/resources/identifiers/list/serviceId"
            target="_blank"
            rel="noopener noreferrer"
        >
            Apple Developer → Identifiers
        </a
        >. Apple does not offer group sync.
    {:else}
        Register Warpgate as a confidential OpenID Connect client (authorization
        code flow) at the provider.
    {/if}
    <a
        href="https://warpgate.null.page/sso/?utm_source=app&utm_content=sso"
        target="_blank"
        rel="noopener noreferrer"
    >
        Documentation
    </a>
</HelpText>
