<script lang="ts">
    import {
        api,
        type LdapServerResponse,
        LdapUsernameAttribute,
        type Tls,
        TlsMode,
    } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import { push } from 'svelte-spa-router'
    import Button from 'ui/Button.svelte'
    import 'ui/layout.css'
    import ConfirmDialog from 'ui/ConfirmDialog.svelte'
    import Input from 'ui/Input.svelte'
    import { defaultLdapPortForTlsMode, testLdapConnection } from './common'
    import LdapAuthenticationField from './LdapAuthenticationField.svelte'
    import LdapConnectionFields from './LdapConnectionFields.svelte'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let server = $state<LdapServerResponse | null>(null)
    let name = $state('')
    let host = $state('')
    let port = $state(389)
    let bindDn = $state('')
    let bindPassword = $state('')
    let userFilter = $state('')
    let baseDns = $state<string[]>([])
    let tls: Tls = $state({
        mode: TlsMode.Preferred,
        verify: true,
    })
    let enabled = $state(true)
    let autoLinkSsoUsers = $state(false)
    let authenticateUsers = $state(false)
    let description = $state('')
    let usernameAttribute = $state<LdapUsernameAttribute>(
        LdapUsernameAttribute.Cn,
    )
    let sshKeyAttribute = $state('sshPublicKey')
    let uuidAttribute = $state('')
    let error = $state<string | null>(null)
    let testResult = $state<{ success: boolean; message: string } | null>(null)
    let isLoaded = $state(false)

    // The port follows the TLS mode only when the mode is changed here. Loading the server
    // must keep its stored port, which may well be custom (e.g. Global Catalog on 3268).
    let portFollowsMode: TlsMode | undefined
    $effect(() => {
        if (!isLoaded) {
            return
        }
        if (portFollowsMode !== undefined && tls.mode !== portFollowsMode) {
            port = defaultLdapPortForTlsMode(tls.mode)
        }
        portFollowsMode = tls.mode
    })

    async function load() {
        const result = await api.getLdapServer({ id: params.id })
        server = result
        name = result.name
        host = result.host
        port = result.port
        bindDn = result.bindDn
        userFilter = result.userFilter
        baseDns = result.baseDns || []
        tls = { mode: result.tlsMode, verify: result.tlsVerify }
        enabled = result.enabled
        autoLinkSsoUsers = result.autoLinkSsoUsers
        authenticateUsers = result.authenticateUsers
        description = result.description || ''
        sshKeyAttribute = result.sshKeyAttribute || 'sshPublicKey'
        uuidAttribute = result.uuidAttribute || ''
        usernameAttribute = result.usernameAttribute
        isLoaded = true
    }

    async function testConnection() {
        error = null
        testResult = null

        if (!bindPassword) {
            error = 'Password is required to test the connection'
            return
        }

        try {
            testResult = await testLdapConnection({
                host,
                port,
                bindDn,
                bindPassword,
                tlsMode: tls.mode,
                tlsVerify: tls.verify,
            })
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function save() {
        error = null

        try {
            await api.updateLdapServer({
                id: params.id,
                updateLdapServerRequest: {
                    name,
                    host,
                    port,
                    bindDn,
                    bindPassword: bindPassword || undefined,
                    userFilter,
                    tlsMode: tls.mode,
                    tlsVerify: tls.verify,
                    enabled,
                    autoLinkSsoUsers,
                    description: description || undefined,
                    usernameAttribute,
                    sshKeyAttribute,
                    uuidAttribute,
                    authenticateUsers,
                },
            })
            await load()
            bindPassword = ''
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    let removing = $state(false)

    async function confirmRemove() {
        try {
            await api.deleteLdapServer({ id: params.id })
            push('/config/ldap-servers')
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function importUsers() {
        await save()
        push(`/config/ldap-servers/${params.id}/users`)
    }
</script>

<Loadable promise={load()}>
    <div>
        <div class="page-summary-bar">
            <div>
                <h1>{name}</h1>
                <div class="text-muted">LDAP server</div>
            </div>
        </div>

        <form onsubmit={(e) => { e.preventDefault(); save() }}>
            <div class="wg-field-stack">
                <Input label="Name" bind:value={name} required />

                <Input label="Description" bind:value={description} />
            </div>

            <LdapConnectionFields
                bind:host
                bind:port
                bind:bindDn
                bind:bindPassword
                bind:tls
                bind:userFilter
                bind:usernameAttribute
                bind:sshKeyAttribute
                bind:uuidAttribute
                passwordPlaceholder="Keep current password"
                passwordRequired={false}
            />

            {#if baseDns.length > 0}
                <div class="mt-4">
                    <!-- svelte-ignore a11y_label_has_associated_control -->
                    <label class="form-label">Base DNs (discovered)</label>
                    <ul class="list-group">
                        {#each baseDns as dn (dn)}
                            <li class="list-group-item">
                                <code>{dn}</code>
                            </li>
                        {/each}
                    </ul>
                </div>
            {/if}

            <!-- <div class="mt-4">
                <div class="form-check form-switch">
                    <input
                        class="form-check-input"
                        type="checkbox"
                        id="enabled"
                        bind:checked={enabled}
                    />
                    <label class="form-check-label" for="enabled">
                        Enabled
                    </label>
                </div>
            </div> -->

            <div class="mt-4">
                <div class="form-check form-switch">
                    <input
                        class="form-check-input"
                        type="checkbox"
                        id="autoLinkSsoUsers"
                        bind:checked={autoLinkSsoUsers}
                    >
                    <label class="form-check-label" for="autoLinkSsoUsers">
                        Auto-link SSO users
                    </label>
                </div>
                <div class="form-text">
                    Automatically link SSO users to their LDAP accounts when
                    they log in
                </div>
            </div>

            <LdapAuthenticationField bind:authenticateUsers {tls} />

            {#if testResult}
                <div
                    class="alert {testResult.success ? 'alert-success' : 'alert-danger'}"
                    role="alert"
                >
                    {testResult.message}
                </div>
            {/if}

            {#if error}
                <div class="alert alert-danger mt-3" role="alert">
                    {error}
                </div>
            {/if}

            <div class="d-flex gap-2 mt-5">
                <Button
                    type="button"
                    class="btn btn-secondary"
                    click={testConnection}
                >
                    Test connection
                </Button>
                <Button type="button" class="btn btn-info" click={importUsers}>
                    Import users
                </Button>
                <div class="me-auto"></div>
                <Button type="button" class="btn btn-primary" click={save}>
                    Save
                </Button>
                <Button
                    type="button"
                    variant="destructive"
                    onclick={() => (removing = true)}
                >
                    Remove
                </Button>
            </div>
        </form>
    </div>
</Loadable>

<ConfirmDialog
    bind:open={removing}
    title="Delete this LDAP server?"
    confirmLabel="Delete server"
    onconfirm={confirmRemove}
    oncancel={() => (removing = false)}
>
    <p>
        Users linked to this directory stop being able to sign in through it.
        Their Warpgate accounts remain, but the credentials that came from the
        directory — including SSH keys loaded from it — are no longer available.
    </p>
    {#if server?.authenticateUsers}
        <p>
            While linked users sign in with their directory password, the
            server cannot be deleted: turn that off and save first, or unlink
            those users.
        </p>
    {/if}
</ConfirmDialog>
