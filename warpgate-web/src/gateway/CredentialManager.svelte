<script lang="ts">
    import {
        faCertificate,
        faIdBadge,
        faKey,
        faKeyboard,
        faMobilePhone,
    } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Badge, Button, Tooltip } from '@sveltestrap/sveltestrap'
    import CertificateCredentialModal from 'admin/CertificateCredentialModal.svelte'
    import CreateOtpModal from 'admin/CreateOtpModal.svelte'
    import CreatePasswordModal from 'admin/CreatePasswordModal.svelte'
    import PublicKeyCredentialModal from 'admin/PublicKeyCredentialModal.svelte'
    import CredentialUsedStateBadge from 'common/CredentialUsedStateBadge.svelte'
    import Loadable from 'common/Loadable.svelte'
    import {
        api,
        CredentialKind,
        type CredentialsState,
        type ExistingCertificateCredential,
        type ExistingOtpCredential,
        type ExistingPublicKeyCredential,
        PasswordState,
    } from 'gateway/lib/api'
    import { deleteCertificateKey } from 'gateway/lib/certificateStore'
    import { serverInfo } from 'gateway/lib/store'
    import Fa from 'svelte-fa'

    let creds: CredentialsState | undefined = $state()

    let creatingPublicKeyCredential = $state(false)
    let issuingCertificateCredential = $state(false)
    let creatingOtpCredential = $state(false)
    let changingPassword = $state(false)

    const initPromise = init()

    async function init() {
        creds = await api.getMyCredentials()
    }

    async function changePassword(password: string) {
        if (!creds) {
            return
        }
        const state = await api.changeMyPassword({
            changePasswordRequest: { password },
        })
        creds.password = state
    }

    async function createPublicKey(label: string, opensshPublicKey: string) {
        if (!creds) {
            return
        }
        const credential = await api.addMyPublicKey({
            newPublicKeyCredential: {
                label,
                opensshPublicKey,
            },
        })
        creds.publicKeys.push(credential)
    }

    async function deletePublicKey(credential: ExistingPublicKeyCredential) {
        if (!creds) {
            return
        }
        creds.publicKeys = creds.publicKeys.filter(c => c.id !== credential.id)
        await api.deleteMyPublicKey(credential)
    }

    async function createOtp(secretKey: number[]) {
        if (!creds) {
            return
        }
        const credential = await api.addMyOtp({
            newOtpCredential: {
                secretKey,
            },
        })
        creds.otp.push(credential)
    }

    async function deleteOtp(credential: ExistingOtpCredential) {
        if (!creds) {
            return
        }
        creds.otp = creds.otp.filter(c => c.id !== credential.id)
        await api.deleteMyOtp(credential)
    }

    async function issueCertificate(label: string, publicKeyPem: string) {
        const response = await api.issueMyCertificate({
            issueCertificateCredentialRequest: {
                label,
                publicKeyPem,
            },
        })
        if (creds) {
            creds.certificates.push(response.credential)
        }
        return response
    }

    async function deleteCertificate(
        credential: ExistingCertificateCredential,
    ) {
        if (!creds) {
            return
        }
        if (confirm('Permanently revoke certificate?')) {
            creds.certificates = creds.certificates.filter(
                c => c.id !== credential.id,
            )
            await api.revokeMyCertificate(credential)
            await deleteCertificateKey(credential.id)
        }
    }

    function policyRequires(kind: CredentialKind): boolean {
        if (!creds?.credentialPolicy) {
            return false
        }
        return Object.values(creds.credentialPolicy).some(
            (combos?: CredentialKind[][]) =>
                combos?.some((combo: CredentialKind[]) =>
                    combo.includes(kind),
                ) ?? false,
        )
    }
</script>

<Loadable promise={initPromise}>
    {#if creds}
        <div class="d-flex align-items-center mt-4 mb-2">
            <h4 class="m-0">Password</h4>
        </div>

        <div class="list-group list-group-flush mb-3">
            <div class="list-group-item credential">
                {#if creds.password === PasswordState.Unset}
                    <span class="label ms-3">
                        Your account has no password set
                    </span>
                {/if}
                {#if creds.password === PasswordState.Set}
                    <Fa fw icon={faKeyboard} />
                    <span class="label ms-3">Password set</span>
                {/if}
                {#if creds.password === PasswordState.MultipleSet}
                    <Fa fw icon={faKeyboard} />
                    <span class="label ms-3">Multiple passwords set</span>
                {/if}

                <span class="ms-auto"></span>
                <Button
                    class="ms-2"
                    color="link"
                    onclick={e => {
                        changingPassword = true
                        e.preventDefault()
                    }}
                >
                    {#if creds.password === PasswordState.Unset}
                        Set password
                    {/if}
                    {#if creds.password === PasswordState.Set}
                        Change
                    {/if}
                    {#if creds.password === PasswordState.MultipleSet}
                        Reset password
                    {/if}
                </Button>
            </div>
        </div>

        {#if creds.password === PasswordState.Unset &&
            policyRequires(CredentialKind.Password)}
            <Alert color="warning">
                Your credential policy requires using a password for
                authentication. Without one, you won't be able to log in.
            </Alert>
        {/if}

        <div class="d-flex align-items-center mt-4 mb-2">
            <h4 class="m-0">One-time passwords</h4>
            <span class="ms-auto"></span>
            <Button
                color="link"
                onclick={e => {
                    creatingOtpCredential = true
                    e.preventDefault()
                }}
            >
                Add device
            </Button>
        </div>

        <div class="list-group list-group-flush mb-3">
            {#each creds.otp as credential (credential.id)}
                <div class="list-group-item credential">
                    <Fa fw icon={faMobilePhone} />
                    <span class="label ms-3">OTP device</span>
                    <span class="ms-auto"></span>
                    <Button
                        class="ms-2"
                        color="link"
                        disabled={($serverInfo?.otpSetupEnforced ?? false) &&
                            creds.otp.length === 1}
                        title={($serverInfo?.otpSetupEnforced ?? false) &&
                        creds.otp.length === 1
                            ? 'One-time passwords are required on this server - add another device first'
                            : ''}
                        onclick={e => {
                            deleteOtp(credential)
                            e.preventDefault()
                        }}
                    >
                        Delete
                    </Button>
                </div>
            {/each}
        </div>

        {#if creds.otp.length === 0 && policyRequires(CredentialKind.Totp)}
            <Alert color="warning">
                Your credential policy requires using a one-time password for
                authentication. Without one, you won't be able to log in.
            </Alert>
        {:else if $serverInfo?.otpSetupEnforced}
            <Alert color="info">
                One-time passwords are required on this server.
            </Alert>
        {:else if creds.otp.length === 0}
            <p class="text-muted small">
                Add an authenticator app as a second factor for logging in.
            </p>
        {/if}

        <div class="d-flex align-items-center mt-4 mb-2">
            <h4 class="m-0">Public keys</h4>
            <span class="ms-auto"></span>
            <Button
                color="link"
                id="addPublicKeyCredentialButton"
                title={creds.ldapLinked ? 'SSH keys are managed by LDAP' : ''}
                onclick={e => {
                    if (creds?.ldapLinked) {
                        return
                    }
                    creatingPublicKeyCredential = true
                    e.preventDefault()
                }}
            >
                Add key
            </Button>
            <Tooltip
                delay="250"
                target="addPublicKeyCredentialButton"
                animation
            >
                Public key credentials will be loaded from LDAP
            </Tooltip>
        </div>

        <div class="list-group list-group-flush mb-3">
            {#each creds.publicKeys as credential (credential.id)}
                <div class="list-group-item credential">
                    <Fa fw icon={faKey} />
                    <div class="main ms-3">
                        <div class="label">{credential.label}</div>
                        <small class="d-block text-muted"
                            >{credential.abbreviated}</small
                        >
                    </div>
                    <span class="ms-auto"></span>
                    <CredentialUsedStateBadge {credential} />
                    <Button
                        class="ms-2"
                        color="link"
                        disabled={creds.ldapLinked}
                        title={creds.ldapLinked
                            ? 'SSH keys are managed by LDAP'
                            : ''}
                        onclick={e => {
                            deletePublicKey(credential)
                            e.preventDefault()
                        }}
                    >
                        Delete
                    </Button>
                </div>
            {/each}
        </div>

        {#if creds.publicKeys.length === 0 &&
            creds.credentialPolicy.ssh?.some(c =>
                c.includes(CredentialKind.PublicKey),
            )}
            <Alert color="warning">
                Your credential policy requires using a public key for
                authentication. Without one, you won't be able to log in.
            </Alert>
        {:else if creds.publicKeys.length === 0 && !creds.ldapLinked}
            <p class="text-muted small">
                Add an SSH public key to connect to SSH targets without a
                password.
            </p>
        {/if}

        <div class="d-flex align-items-center mt-4 mb-2">
            <h4 class="m-0">Certificates</h4>
            <span class="ms-auto"></span>
            <Button
                color="link"
                onclick={e => {
                    issuingCertificateCredential = true
                    e.preventDefault()
                }}
            >
                Issue certificate
            </Button>
        </div>

        <div class="list-group list-group-flush mb-3">
            {#each creds.certificates as credential (credential.id)}
                <div class="list-group-item credential">
                    <Fa fw icon={faCertificate} />
                    <div class="main ms-3 abbreviate">
                        <div class="label">{credential.label}</div>
                        <small class="d-block text-muted abbreviate"
                            >SHA-256:
                            <code>{credential.fingerprint}</code></small
                        >
                    </div>
                    <span class="ms-auto"></span>
                    <CredentialUsedStateBadge {credential} />
                    <Button
                        color="link"
                        class="ms-2"
                        onclick={e => {
                            deleteCertificate(credential)
                            e.preventDefault()
                        }}
                    >
                        Delete
                    </Button>
                </div>
            {/each}
        </div>

        {#if creds.certificates.length === 0 &&
            creds.credentialPolicy.kubernetes?.some(c =>
                c.includes(CredentialKind.Certificate),
            )}
            <Alert color="warning">
                Your credential policy requires using a certificate for
                authentication. Without one, you won't be able to log in.
            </Alert>
        {:else if creds.certificates.length === 0}
            <p class="text-muted small">
                Issue a client certificate to connect to Kubernetes targets.
            </p>
        {/if}

        {#if creds.sso.length > 0}
            <div class="d-flex align-items-center mt-4 mb-2">
                <h4 class="m-0">Single sign-on</h4>
            </div>

            <div class="list-group list-group-flush mb-3">
                {#each creds.sso as credential (credential.id)}
                    <div class="list-group-item credential">
                        <Fa fw icon={faIdBadge} />
                        <span class="label ms-3">
                            {credential.bootstrapValue ?? credential.subject}
                            ({credential.providerName})
                            {#if !credential.subject}
                                <Badge color="warning">Pending</Badge>
                            {/if}
                        </span>
                    </div>
                {/each}
            </div>
        {/if}
    {/if}
</Loadable>

{#if changingPassword}
    <CreatePasswordModal
        bind:isOpen={changingPassword}
        create={changePassword}
    />
{/if}

{#if creatingPublicKeyCredential}
    <PublicKeyCredentialModal
        bind:isOpen={creatingPublicKeyCredential}
        save={createPublicKey}
    />
{/if}

{#if creatingOtpCredential && $serverInfo?.username}
    <CreateOtpModal
        bind:isOpen={creatingOtpCredential}
        username={$serverInfo.username}
        create={createOtp}
    />
{/if}

{#if issuingCertificateCredential && $serverInfo?.username}
    <CertificateCredentialModal
        bind:isOpen={issuingCertificateCredential}
        save={issueCertificate}
        username={$serverInfo.username}
        onClose={() => {
            issuingCertificateCredential = false
        }}
    />
{/if}

<style lang="scss">
    .credential {
        display: flex;
        align-items: center;
        padding-left: 0;
        padding-right: 0;
    }
</style>
