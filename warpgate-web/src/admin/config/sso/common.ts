import type {
    SsoProvider,
    SsoProviderConfig,
    SsoProviderRequest,
    SsoProviderSettings,
    UserRequireCredentialsPolicy,
} from 'admin/lib/api'
import {
    SsoProviderReturnUrlPrefix,
    SsoReturnUrlDomainPreference,
} from 'admin/lib/api'
import { isSecretRef } from 'common/SecretRefInput.svelte'

export type SsoKind = SsoProviderSettings['type']

export const SSO_KINDS: {
    kind: SsoKind
    label: string
    description: string
}[] = [
    {
        kind: 'azure',
        label: 'Microsoft Entra ID',
        description: 'Accounts of a Microsoft Entra (Azure AD) tenant',
    },
    {
        kind: 'google',
        label: 'Google',
        description: 'Google accounts, with optional Workspace group sync',
    },
    {
        kind: 'custom',
        label: 'Generic OpenID Connect',
        description: 'Keycloak, Okta, Authentik and any other OIDC provider',
    },
    {
        kind: 'apple',
        label: 'Apple',
        description: 'Sign in with Apple',
    },
]

export function ssoKindLabel(kind: SsoKind): string {
    return SSO_KINDS.find(k => k.kind === kind)?.label ?? kind
}

/** The issuer or tenant, which tells providers of one kind apart */
export function ssoIssuerLabel(provider: SsoProviderSettings): string {
    switch (provider.type) {
        case 'azure':
            return provider.tenant
        case 'custom':
            return provider.issuerUrl
        default:
            return ''
    }
}

export interface RoleMappingRow {
    id: number
    group: string
    roles: string[]
}

let nextRowId = 1

export function newRoleMappingRow(
    group = '',
    roles: string[] = [],
): RoleMappingRow {
    return { id: nextRowId++, group, roles }
}

/** The form's flat view of a provider. Lists of words are edited as text */
export interface SsoProviderForm {
    kind: SsoKind
    name: string
    enabled: boolean
    label: string
    clientId: string
    clientSecret: string
    tenant: string
    issuerUrl: string
    discoveryUrl: string
    scopes: string
    keyId: string
    teamId: string
    serviceAccountEmail: string
    serviceAccountKey: string
    adminEmail: string
    // Off: group names are role names and SSO manages every role
    mapRoles: boolean
    roleMappings: RoleMappingRow[]
    mapAdminRoles: boolean
    adminRoleMappings: RoleMappingRow[]
    rolesClaim: string
    adminRolesClaim: string
    trustedAudiences: string
    trustUnknownAudiences: boolean
    autoCreateUsers: boolean
    /** Empty: none */
    bootstrapClaim: string
    // Off: created users get the global default policy
    customCredentialPolicy: boolean
    defaultCredentialPolicy: UserRequireCredentialsPolicy
    returnUrlDomain: SsoReturnUrlDomainPreference
    returnUrlPrefix: SsoProviderReturnUrlPrefix
    returnDomainWhitelist: string
    kubernetesClientId: string
    kubernetesScopes: string
    kubernetesClientSecret: string
    disableLocalLogout: boolean
}

export function newSsoProviderForm(
    kind: SsoKind,
    takenNames: string[],
): SsoProviderForm {
    const base = kind === 'custom' ? 'sso' : kind
    let name = base
    for (let n = 2; takenNames.includes(name); n++) {
        name = `${base}-${n}`
    }
    return {
        kind,
        name,
        enabled: true,
        label: '',
        clientId: '',
        clientSecret: '',
        tenant: '',
        issuerUrl: '',
        discoveryUrl: '',
        scopes: 'email profile',
        keyId: '',
        teamId: '',
        serviceAccountEmail: '',
        serviceAccountKey: '',
        adminEmail: '',
        mapRoles: false,
        roleMappings: [],
        mapAdminRoles: false,
        adminRoleMappings: [],
        rolesClaim: '',
        adminRolesClaim: '',
        trustedAudiences: '',
        trustUnknownAudiences: false,
        autoCreateUsers: false,
        bootstrapClaim: 'email',
        customCredentialPolicy: false,
        defaultCredentialPolicy: {},
        returnUrlDomain: SsoReturnUrlDomainPreference.ExternalHost,
        // Entra ID refuses a redirect URI with `@` in its path
        returnUrlPrefix:
            kind === 'azure'
                ? SsoProviderReturnUrlPrefix.Underscore
                : SsoProviderReturnUrlPrefix.At,
        returnDomainWhitelist: '',
        kubernetesClientId: '',
        kubernetesScopes: '',
        kubernetesClientSecret: '',
        disableLocalLogout: false,
    }
}

const words = (text: string): string[] => text.split(/[\s,]+/).filter(Boolean)
const optional = (text: string): string | undefined => text.trim() || undefined
const optionalWords = (text: string): string[] | undefined => {
    const list = words(text)
    return list.length ? list : undefined
}
// A stored secret comes back blank; a reference to one comes back as it is
const storedReference = (secret: string | undefined): string =>
    isSecretRef(secret) ? (secret ?? '') : ''

function mappingsToForm(
    mappings: Record<string, string[]> | undefined,
): RoleMappingRow[] {
    return Object.entries(mappings ?? {}).map(([group, roles]) =>
        newRoleMappingRow(group, roles),
    )
}

function mappingsFromForm(
    enabled: boolean,
    rows: RoleMappingRow[],
): Record<string, string[]> | undefined {
    if (!enabled) {
        return undefined
    }
    const mappings: Record<string, string[]> = {}
    for (const row of rows) {
        const group = row.group.trim()
        if (group) {
            mappings[group] = [
                ...new Set([...(mappings[group] ?? []), ...row.roles]),
            ]
        }
    }
    return mappings
}

export function ssoProviderToForm(provider: SsoProvider): SsoProviderForm {
    const p = provider.provider
    const form = newSsoProviderForm(p.type, [])
    form.name = provider.name
    form.enabled = provider.enabled ?? true
    form.label = provider.label ?? ''
    form.clientId = p.clientId
    form.clientSecret = storedReference(p.clientSecret)
    form.autoCreateUsers = provider.autoCreateUsers ?? false
    form.bootstrapClaim = provider.bootstrapClaim ?? ''
    form.customCredentialPolicy = !!provider.defaultCredentialPolicy
    form.defaultCredentialPolicy = provider.defaultCredentialPolicy ?? {}
    form.returnUrlDomain = provider.returnUrlDomain ?? form.returnUrlDomain
    form.returnUrlPrefix = provider.returnUrlPrefix ?? form.returnUrlPrefix
    form.returnDomainWhitelist = (provider.returnDomainWhitelist ?? []).join(
        ' ',
    )
    form.kubernetesClientId = provider.kubernetes?.clientId ?? ''
    form.kubernetesScopes = (provider.kubernetes?.scopes ?? []).join(' ')
    form.kubernetesClientSecret = provider.kubernetes?.clientSecret ?? ''
    form.disableLocalLogout = provider.disableLocalLogout ?? false

    if (p.type === 'google') {
        form.serviceAccountEmail = p.serviceAccountEmail ?? ''
        form.serviceAccountKey = storedReference(p.serviceAccountKey)
        form.adminEmail = p.adminEmail ?? ''
    }
    if (p.type === 'apple') {
        form.keyId = p.keyId
        form.teamId = p.teamId
    }
    if (p.type === 'azure') {
        form.tenant = p.tenant
    }
    if (p.type === 'custom') {
        form.issuerUrl = p.issuerUrl
        form.discoveryUrl = p.discoveryUrl ?? ''
        form.scopes = p.scopes.join(' ')
        form.trustedAudiences = (p.additionalTrustedAudiences ?? []).join(' ')
        form.trustUnknownAudiences = p.trustUnknownAudiences ?? false
    }
    form.mapRoles = !!provider.roleMappings
    form.roleMappings = mappingsToForm(provider.roleMappings)
    form.mapAdminRoles = !!provider.adminRoleMappings
    form.adminRoleMappings = mappingsToForm(provider.adminRoleMappings)
    if (p.type === 'azure' || p.type === 'custom') {
        form.rolesClaim = p.rolesClaim ?? ''
        form.adminRolesClaim = p.adminRolesClaim ?? ''
    }
    return form
}

export function ssoProviderSettings(
    form: SsoProviderForm,
): SsoProviderSettings {
    const client = {
        clientId: form.clientId.trim(),
        clientSecret: form.clientSecret,
    }
    const claims = {
        rolesClaim: optional(form.rolesClaim),
        adminRolesClaim: optional(form.adminRolesClaim),
    }
    switch (form.kind) {
        case 'google':
            return {
                type: 'google',
                ...client,
                serviceAccountEmail: optional(form.serviceAccountEmail),
                serviceAccountKey: optional(form.serviceAccountEmail)
                    ? form.serviceAccountKey
                    : undefined,
                adminEmail: optional(form.adminEmail),
            }
        case 'apple':
            return {
                type: 'apple',
                ...client,
                keyId: form.keyId.trim(),
                teamId: form.teamId.trim(),
            }
        case 'azure':
            return {
                type: 'azure',
                ...client,
                ...claims,
                tenant: form.tenant.trim(),
            }
        case 'custom':
            return {
                type: 'custom',
                ...client,
                ...claims,
                issuerUrl: form.issuerUrl.trim(),
                discoveryUrl: optional(form.discoveryUrl),
                scopes: words(form.scopes),
                additionalTrustedAudiences: optionalWords(
                    form.trustedAudiences,
                ),
                trustUnknownAudiences: form.trustUnknownAudiences,
            }
    }
}

export function ssoProviderConfig(form: SsoProviderForm): SsoProviderConfig {
    // Apple sends no groups, and the API refuses mappings on it
    const mapsRoles = form.kind !== 'apple'
    return {
        name: form.name,
        enabled: form.enabled,
        label: optional(form.label),
        provider: ssoProviderSettings(form),
        returnDomainWhitelist: optionalWords(form.returnDomainWhitelist),
        returnUrlDomain: form.returnUrlDomain,
        returnUrlPrefix: form.returnUrlPrefix,
        autoCreateUsers: form.autoCreateUsers,
        bootstrapClaim: form.bootstrapClaim.trim() || null,
        roleMappings: mappingsFromForm(
            mapsRoles && form.mapRoles,
            form.roleMappings,
        ),
        adminRoleMappings: mappingsFromForm(
            mapsRoles && form.mapAdminRoles,
            form.adminRoleMappings,
        ),
        defaultCredentialPolicy: form.customCredentialPolicy
            ? form.defaultCredentialPolicy
            : undefined,
        kubernetes: form.kubernetesClientId.trim()
            ? {
                  clientId: form.kubernetesClientId.trim(),
                  scopes: optionalWords(form.kubernetesScopes),
                  clientSecret: optional(form.kubernetesClientSecret),
              }
            : undefined,
        disableLocalLogout: form.disableLocalLogout,
    }
}

export function ssoProviderRequest(
    form: SsoProviderForm,
    skipVerification: boolean,
): SsoProviderRequest {
    return { ...ssoProviderConfig(form), skipVerification }
}

/**
 * Settings that only the provider's discovery needs. The issuer can be
 * checked before the rest of the form is filled in. `undefined` while the
 * kind has a fixed issuer or the issuer is not entered yet
 */
export function ssoDiscoveryProbe(
    form: SsoProviderForm,
): SsoProviderConfig | undefined {
    const client = { clientId: 'probe', clientSecret: '' }
    // Settings outside the provider do not affect discovery, and defaults
    // keep the probe from changing with them
    const defaults = newSsoProviderForm(form.kind, [])
    if (form.kind === 'azure' && /^[A-Za-z0-9.-]+$/.test(form.tenant.trim())) {
        return probe(defaults, {
            type: 'azure',
            ...client,
            tenant: form.tenant.trim(),
        })
    }
    if (
        form.kind === 'custom' &&
        /^https?:\/\/.+/.test(form.issuerUrl.trim())
    ) {
        return probe(defaults, {
            type: 'custom',
            ...client,
            issuerUrl: form.issuerUrl.trim(),
            discoveryUrl: optional(form.discoveryUrl),
            scopes: [],
        })
    }
    return undefined
}

/** Settings that decide a provider's URLs, with the rest filled in */
export function ssoUrlProbe(form: SsoProviderForm): SsoProviderConfig {
    return probe(form, {
        type: 'custom',
        clientId: 'probe',
        clientSecret: '',
        issuerUrl: 'https://probe.invalid',
        scopes: [],
    })
}

function probe(
    form: SsoProviderForm,
    provider: SsoProviderSettings,
): SsoProviderConfig {
    return {
        name: form.name.trim() || 'name',
        provider,
        returnDomainWhitelist: optionalWords(form.returnDomainWhitelist),
        returnUrlDomain: form.returnUrlDomain,
        returnUrlPrefix: form.returnUrlPrefix,
        bootstrapClaim: form.bootstrapClaim.trim() || null,
    }
}
