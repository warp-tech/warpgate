<script lang="ts">
    import { Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type ParameterValues,
        type SsoProvider,
        SsoProviderReturnUrlPrefix,
        type SsoProviderUrls,
        SsoReturnUrlDomainPreference,
        type TestSsoProviderResponse,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Section from 'admin/lib/Section.svelte'
    import SectionedForm from 'admin/lib/SectionedForm.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import { stringifyError } from 'common/errors'
    import InfoBox from 'common/InfoBox.svelte'
    import SecretRefInput from 'common/SecretRefInput.svelte'
    import AuthPolicyEditor from '../users/AuthPolicyEditor.svelte'
    import {
        type SsoProviderForm,
        ssoDiscoveryProbe,
        ssoUrlProbe,
    } from './common'
    import RoleMappingsEditor from './RoleMappingsEditor.svelte'
    import SsoSetupHint from './SsoSetupHint.svelte'

    interface Props {
        form: SsoProviderForm
        error: string | null
        // Absent while creating
        provider?: SsoProvider
    }

    async function resetBindings() {
        if (
            !provider ||
            !confirm(
                `Reset the subject bindings of ${provider.name}? Each credential will be bound again the next time the user logs in.`,
            )
        ) {
            return
        }
        error = null
        try {
            const { ambiguous } = await api.resetSsoProviderBindings({
                id: provider.id,
            })
            provider = await api.getSsoProviderConfig({ id: provider.id })
            if (ambiguous) {
                error = `${ambiguous} credentials have duplicate claim values and have been skipped.`
            }
        } catch (e) {
            error = await stringifyError(e)
            throw e
        }
    }

    let { form = $bindable(), error = $bindable(), provider }: Props = $props()
    const creating = $derived(!provider)
    const claim = $derived(form.bootstrapClaim.trim())

    const mapsRoles = $derived(form.kind !== 'apple')
    const readsClaims = $derived(
        form.kind === 'azure' || form.kind === 'custom',
    )

    let globalParameters = $state<ParameterValues | undefined>()
    let roles = $state<string[]>([])
    let adminRoles = $state<string[]>([])
    api.getParameters().then(p => {
        globalParameters = p
    })
    api.getRoles().then(r => {
        roles = r.map(role => role.name)
    })
    api.getAdminRoles().then(r => {
        adminRoles = r.map(role => role.name)
    })

    // Each check depends on a few fields only; a serialized probe keeps the
    // other fields from re-running it
    const urlProbe = $derived(JSON.stringify(ssoUrlProbe(form)))
    let urls = $state<SsoProviderUrls | undefined>()
    $effect(() => {
        const ssoProviderConfig = JSON.parse(urlProbe)
        const timer = setTimeout(async () => {
            urls = await api.previewSsoProviderUrls({ ssoProviderConfig })
        }, 300)
        return () => clearTimeout(timer)
    })

    const discoveryProbe = $derived(JSON.stringify(ssoDiscoveryProbe(form)))
    let discovery = $state<TestSsoProviderResponse | 'checking' | undefined>()
    $effect(() => {
        discovery = undefined
        if (!discoveryProbe) {
            return
        }
        const ssoProviderConfig = JSON.parse(discoveryProbe)
        let current = true
        const timer = setTimeout(async () => {
            discovery = 'checking'
            const result = await api.testSsoProvider({ ssoProviderConfig })
            if (current) {
                discovery = result
            }
        }, 500)
        return () => {
            current = false
            clearTimeout(timer)
        }
    })
    const discovered = $derived(
        typeof discovery === 'object' && !discovery.error
            ? discovery
            : undefined,
    )
    // Claims about the token or the login. None says who the user is or
    // which groups they have
    const TOKEN_CLAIMS = new Set([
        'sub',
        'iss',
        'aud',
        'azp',
        'exp',
        'iat',
        'nbf',
        'jti',
        'nonce',
        'auth_time',
        'acr',
        'amr',
        'sid',
        'at_hash',
        'c_hash',
        's_hash',
    ])
    // Not text, or not specific to one user
    const NOT_IDENTIFYING_CLAIMS = new Set([
        'email_verified',
        'phone_number_verified',
        'updated_at',
        'address',
        'groups',
        'roles',
        'locale',
        'zoneinfo',
        'gender',
        'birthdate',
        'picture',
    ])
    const discoveredClaims = $derived.by(() => {
        const claims = discovered?.claimsSupported
        return claims
            ? claims.filter(claim => !TOKEN_CLAIMS.has(claim)).sort()
            : undefined
    })
    const bootstrapClaims = $derived(
        [
            ...new Set([
                'email',
                'preferred_username',
                ...(discoveredClaims ?? []),
            ]),
        ].filter(claim => !NOT_IDENTIFYING_CLAIMS.has(claim)),
    )
    const offersClaim = (claim: string) =>
        !discovered?.claimsSupported ||
        discovered.claimsSupported.includes(claim)
</script>

<SectionedForm>
    <Section id="general" title="General">
        <FormGroup floating label="Name">
            <Input
                bind:value={form.name}
                required
                disabled={!creating}
                maxlength={64}
                pattern="[A-Za-z0-9_\-]+"
            />
        </FormGroup>
        {#if creating}
            <HelpText class="mb-3"> Cannot be changed later. </HelpText>
        {/if}

        <Input
            type="switch"
            class="mt-3"
            label="Active"
            bind:checked={form.enabled}
        />
        <HelpText class="mb-3">
            A provider can be temporarily disabled, preventing existing users
            from logging in through it.
        </HelpText>
    </Section>

    <Section
        id="idp-config"
        bodyTitle="Provider-side configuration"
        title="Config"
        collapsible
        collapsed={!creating}
    >
        <HelpText>
            This is the information about Warpgate that the SSO provider needs
            to know
        </HelpText>
        <SsoSetupHint kind={form.kind} />
        {#if urls?.returnUrl}
            <CopyableTextArea
                label="Login redirect URI"
                value={urls.returnUrl}
            />
            <HelpText class="mb-4">
                Register this as the redirect URI of the application at the
                provider.
            </HelpText>
        {:else if urls}
            <InfoBox variant="warning">
                The redirect URI is unknown: {urls.urlError}. Set the
                <code>external_host</code>
                option in the config file, or check the allowed return domains.
            </InfoBox>
        {/if}
        {#if urls?.backchannelLogoutUrl}
            <CopyableTextArea
                label="Back-channel logout URI"
                value={urls.backchannelLogoutUrl}
            />
            <HelpText class="mb-3">
                Optionally register this at the provider to automatically log
                out Warpgate sessions when the user logs out at the provider.
            </HelpText>
        {/if}
    </Section>

    <Section
        id="provider-config"
        bodyTitle="Provider information"
        title="Provider"
    >
        <HelpText> Copy and paste these from the SSO provider </HelpText>

        {#if form.kind === 'azure'}
            <FormGroup floating label="Directory (tenant) ID">
                <Input
                    bind:value={form.tenant}
                    required
                    maxlength={255}
                    pattern="[A-Za-z0-9.\-]+"
                />
            </FormGroup>
        {/if}

        {#if form.kind === 'custom'}
            <FormGroup floating label="Issuer URL">
                <Input
                    type="url"
                    bind:value={form.issuerUrl}
                    required
                    maxlength={2048}
                    pattern="https?://.+"
                />
            </FormGroup>
        {/if}

        {#if discovery === 'checking'}
            <small class="d-block text-muted mb-3">
                Checking the provider…
            </small>
        {:else if discovered}
            <small class="d-block text-success mb-3">Provider found</small>
        {:else if discovery?.error}
            <small class="d-block text-danger mb-3">{discovery.error}</small>
        {/if}

        <FormGroup
            floating
            label={form.kind === 'apple' ? 'Services ID' : 'Client ID'}
        >
            <Input bind:value={form.clientId} required maxlength={255} />
        </FormGroup>

        {#if form.kind === 'apple'}
            <FormGroup floating label="Team ID">
                <Input bind:value={form.teamId} required maxlength={255} />
            </FormGroup>
            <FormGroup floating label="Key ID">
                <Input bind:value={form.keyId} required maxlength={255} />
            </FormGroup>
        {/if}
        <SecretRefInput
            bind:value={form.clientSecret}
            inlineLabel={form.kind === 'apple'
                ? 'Private key (.p8 contents)'
                : 'Client secret'}
            multiline={form.kind === 'apple' || form.kind === 'google'}
            required={creating}
            placeholder={creating ? undefined : 'Unchanged'}
        />
    </Section>

    <Section id="users" title="Users">
        <FormGroup floating label="First login claim">
            <Input
                bind:value={form.bootstrapClaim}
                maxlength={255}
                list="sso-bootstrap-claims"
            />
        </FormGroup>
        <datalist id="sso-bootstrap-claims">
            {#each bootstrapClaims as claim (claim)}
                <option value={claim}></option>
            {/each}
        </datalist>
        {#if provider?.pendingCredentialCount &&
            claim !== (provider.bootstrapClaim ?? '')}
            <InfoBox variant="warning">
                {provider.pendingCredentialCount} pending credentials are mapped
                to the {provider.bootstrapClaim} claim and will need to be
                edited manually.
            </InfoBox>
        {/if}
        {#if claim && claim !== 'email'}
            <InfoBox variant="warning">
                The provider can only verify the value of the
                <code>email</code> claim. Make sure you're using a claim that
                users cannot control themselves.
            </InfoBox>
        {/if}
        <HelpText class="mb-3">
            This claim is used when you're manually adding SSO credentials for
            users. It will be matched on first login and upgraded to a
            <code>sub</code> claim after that. If left empty, every credential
            needs a <code>sub</code> claim value entered manually.
        </HelpText>

        <Input
            type="switch"
            label="Automatically create users on first login"
            bind:checked={form.autoCreateUsers}
        />
        <HelpText class="mb-3">
            Otherwise only users with a matching SSO credential can log in.
        </HelpText>
        {#if form.autoCreateUsers}
            <Input
                type="switch"
                label="Custom auth policy for newly created users"
                bind:checked={form.customCredentialPolicy}
            />
            {#if form.customCredentialPolicy && globalParameters}
                <AuthPolicyEditor
                    bind:value={form.defaultCredentialPolicy}
                    {globalParameters}
                />
            {/if}
        {/if}
    </Section>

    {#if mapsRoles}
        {#snippet unmappedRolesHint()}
            <HelpText class="mb-3">
                Without mapping, Warpgate will interpret the claim as a list of
                literal role names and will remove any roles not mentioned in
                the claim.
            </HelpText>
        {/snippet}

        <Section id="roles" title="Role sync" collapsed collapsible>
            {#if form.kind === 'google'}
                <InfoBox class="mb-3" variant="warning">
                    Google does not send a groups claim at login. To sync roles,
                    Warpgate needs to look up the user's Workspace groups via a
                    service account with domain-wide delegation for the Admin
                    SDK directory scope. Leave it empty to skip role sync.
                </InfoBox>
                <FormGroup floating label="Service account e-mail">
                    <Input
                        type="email"
                        bind:value={form.serviceAccountEmail}
                        maxlength={255}
                    />
                </FormGroup>
                {#if form.serviceAccountEmail.trim()}
                    <FormGroup floating label="Workspace admin e-mail">
                        <Input
                            type="email"
                            bind:value={form.adminEmail}
                            required
                            maxlength={255}
                        />
                    </FormGroup>
                    <SecretRefInput
                        bind:value={form.serviceAccountKey}
                        inlineLabel="Service account private key (PEM)"
                        multiline
                        required={creating}
                        placeholder={creating ? undefined : 'Unchanged'}
                    />
                {/if}
            {/if}

            {#if readsClaims}
                <FormGroup floating label="Roles claim">
                    <Input
                        bind:value={form.rolesClaim}
                        placeholder="warpgate_roles"
                        list="sso-claims-supported"
                        maxlength={255}
                    />
                </FormGroup>
                <FormGroup floating label="Admin roles claim">
                    <Input
                        bind:value={form.adminRolesClaim}
                        placeholder="warpgate_admin_roles"
                        list="sso-claims-supported"
                        maxlength={255}
                    />
                </FormGroup>
                <datalist id="sso-claims-supported">
                    {#each discoveredClaims ?? [] as claim (claim)}
                        <option value={claim}></option>
                    {/each}
                </datalist>
                <HelpText class="mb-3">
                    Choose a custom claim that contains the user's groups.
                    {#if form.kind === 'azure'}
                        In Entra, <code>groups</code> carries group object IDs
                        and
                        <code>roles</code>
                        carries app role values.
                    {/if}
                    {#if form.rolesClaim.trim() &&
                        !offersClaim(form.rolesClaim.trim())}
                        <span class="d-block text-warning">
                            The provider does not offer a
                            <code>{form.rolesClaim.trim()}</code>
                            claim.
                        </span>
                    {/if}
                </HelpText>
            {/if}

            <Input
                type="switch"
                label="Map groups to access roles"
                bind:checked={form.mapRoles}
            />
            {#if form.mapRoles}
                <RoleMappingsEditor
                    bind:rows={form.roleMappings}
                    {roles}
                    groupPlaceholder="Group (* for any)"
                />
            {:else}
                {@render unmappedRolesHint()}
            {/if}

            <Input
                type="switch"
                label="Map groups to admin roles"
                bind:checked={form.mapAdminRoles}
            />
            {#if form.mapAdminRoles}
                <RoleMappingsEditor
                    bind:rows={form.adminRoleMappings}
                    roles={adminRoles}
                    groupPlaceholder="Group"
                />
            {:else}
                {@render unmappedRolesHint()}
            {/if}
        </Section>
    {/if}

    <Section id="advanced" title="Advanced" collapsed collapsible>
        <FormGroup floating label="Custom login button label">
            <Input bind:value={form.label} maxlength={255} />
        </FormGroup>
        {#if form.kind === 'custom'}
            <h6 class="mb-3">OpenID Connect</h6>
            <FormGroup floating label="Scopes (space separated)">
                <Input bind:value={form.scopes} />
            </FormGroup>
            {#if discovered?.scopesSupported}
                <HelpText class="mb-3">
                    Scopes the provider lists:
                    {discovered.scopesSupported.join(', ')}
                </HelpText>
            {/if}
            <FormGroup floating label="Discovery URL override">
                <Input
                    type="url"
                    bind:value={form.discoveryUrl}
                    maxlength={2048}
                    pattern="https?://.+"
                />
            </FormGroup>
            <HelpText class="mb-3">
                Only if the discovery document is not at the issuer URL.
            </HelpText>
            <FormGroup floating label="Additional trusted audiences">
                <Input bind:value={form.trustedAudiences} />
            </FormGroup>
            <Input
                type="switch"
                label="Trust unknown audiences"
                bind:checked={form.trustUnknownAudiences}
            />
            <HelpText class="mb-3">
                Accepts ID tokens issued for other clients of this provider.
            </HelpText>
        {/if}

        <h6 class="mt-4 mb-3">Return URL</h6>
        <FormGroup floating label="Return to">
            <Input type="select" bind:value={form.returnUrlDomain}>
                <option value={SsoReturnUrlDomainPreference.ExternalHost}>
                    The external host
                </option>
                <option value={SsoReturnUrlDomainPreference.HostHeader}>
                    The host the user came from
                </option>
            </Input>
        </FormGroup>
        <FormGroup floating label="Allowed return domains (space separated)">
            <Input
                bind:value={form.returnDomainWhitelist}
                placeholder="Any domain"
            />
        </FormGroup>
        <HelpText class="mb-3">
            If specified, must include the return host itself.
        </HelpText>
        <FormGroup floating label="Path prefix">
            <Input type="select" bind:value={form.returnUrlPrefix}>
                <option value={SsoProviderReturnUrlPrefix.At}>
                    /@warpgate
                </option>
                <option value={SsoProviderReturnUrlPrefix.Underscore}>
                    /_warpgate
                </option>
            </Input>
        </FormGroup>

        <Input
            type="switch"
            label="Only allow logging out at the provider"
            bind:checked={form.disableLocalLogout}
        />
        <HelpText>Hides the logout button in Warpgate</HelpText>

        {#if provider &&
            provider.credentialCount > provider.pendingCredentialCount}
            <div class="d-flex align-items-center gap-3">
                <div>
                    <div>Subject-bound credentials</div>
                    <div class="text-muted">
                        Resetting clears the stored subject values
                    </div>
                </div>
                <strong class="ms-auto">
                    {provider.credentialCount - provider.pendingCredentialCount}
                    credentials
                </strong>
                <Button color="secondary" onclick={resetBindings}>
                    Reset
                </Button>
            </div>
        {/if}
    </Section>

    <Section id="kubelogin" title="kubelogin" collapsible collapsed>
        <HelpText>
            Refer to the
            <a
                href="https://warpgate.null.page/targets/kubernetes/#single-sign-on-with-kubelogin"
                target="_blank"
                rel="noopener noreferrer"
            >
                Documentation
            </a>
            to learn more about <code>kubelogin</code> configuration
        </HelpText>

        <FormGroup floating label="kubectl client ID">
            <Input bind:value={form.kubernetesClientId} maxlength={255} />
        </FormGroup>
        <HelpText class="mb-3">
            Lets users log in to Kubernetes targets with kubelogin.
            {#if form.kind === 'custom'}
                Unless it is the client ID above, add it to the trusted
                audiences.
            {:else}
                Must match the client ID above.
            {/if}
        </HelpText>
        {#if form.kubernetesClientId.trim()}
            <FormGroup floating label="kubectl scopes">
                <Input
                    bind:value={form.kubernetesScopes}
                    placeholder="openid email profile"
                />
            </FormGroup>
            <FormGroup floating label="kubectl client secret">
                <Input
                    bind:value={form.kubernetesClientSecret}
                    maxlength={1024}
                />
            </FormGroup>
            <HelpText>
                Handed to every user in their kubeconfig, so not a secret.
            </HelpText>
        {/if}
    </Section>
</SectionedForm>
