<script lang="ts">
    import { faExternalLink } from '@fortawesome/free-solid-svg-icons'
    import { Alert, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        PostQuantumTargetProtocol,
        type SSHClientKey,
        SshCryptoLevel,
        type Target,
        type TargetOptionsTargetSSHOptions,
    } from 'admin/lib/api'
    import PostQuantumOverride from 'admin/lib/PostQuantumOverride.svelte'
    import Section from 'admin/lib/Section.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import DurationInput from 'common/DurationInput.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import SecretRefInput, {
        loadSecretBackends,
    } from 'common/SecretRefInput.svelte'
    import { TargetKind } from 'gateway/lib/api'
    import { serverInfo } from 'gateway/lib/store'
    import { untrack } from 'svelte'
    import Fa from 'svelte-fa'
    import CertificateOptions from './CertificateOptions.svelte'
    import TargetSshHostKeyChecker from './KeyChecker.svelte'

    interface Props {
        id: string
        name: string
        options: TargetOptionsTargetSSHOptions
    }

    let { id, name, options }: Props = $props()

    let hostKeyCheckInvalidated = $state(false)
    let sshTargets = $state<Target[]>([])
    let clientKeys = $state<SSHClientKey[]>([])

    api.getSshOwnKeys().then(keys => {
        clientKeys = keys
    })

    let hasSecretBackends = $state(false)
    loadSecretBackends().then(backends => {
        hasSecretBackends = backends.length > 0
    })

    $effect(() => {
        options // run effect when options get reassigned after saving
        hostKeyCheckInvalidated = false
    })

    api.getTargets().then(targets => {
        sshTargets = targets.filter(
            t => t.options.kind === TargetKind.Ssh && t.id !== id,
        )
    })

    // svelte-ignore state_referenced_locally
    let jumpHostSelectValue = $state(options.jumpHost ?? '')

    $effect(() => {
        const val = jumpHostSelectValue
        untrack(() => {
            options.jumpHost = val || undefined
        })
    })

    // Re-sync from options when the prop is reassigned (e.g. after save)
    $effect(() => {
        const jumpHost = options.jumpHost
        untrack(() => {
            jumpHostSelectValue = jumpHost ?? ''
        })
    })

    // svelte-ignore state_referenced_locally
    let clientKeySelectValue = $state(
        options.auth.kind === 'PublicKey' ? (options.auth.keyId ?? '') : '',
    )

    $effect(() => {
        const val = clientKeySelectValue
        untrack(() => {
            if (options.auth.kind === 'PublicKey') {
                options.auth.keyId = val || undefined
            }
        })
    })

    $effect(() => {
        const keyId =
            options.auth.kind === 'PublicKey' ? options.auth.keyId : undefined
        untrack(() => {
            clientKeySelectValue = keyId ?? ''
        })
    })
</script>

<Section title="Connection" id="connection">
    <OnboardingHint>
        This is how Warpgate itself should connect to this target.
    </OnboardingHint>

    <div class="row">
        {#if sshTargets.length}
            <div class="col">
                <FormGroup floating label="Jump host">
                    <select
                        class="form-control"
                        bind:value={jumpHostSelectValue}
                    >
                        <option value="">Direct connection</option>
                        {#each sshTargets as target (target.id)}
                            <option value={target.id}>{target.name}</option>
                        {/each}
                    </select>
                </FormGroup>
            </div>
        {/if}
        <div class="col" style="flex-grow: 2">
            <FormGroup floating label="Target host">
                <input
                    class="form-control"
                    bind:value={options.host}
                    onchange={() => (hostKeyCheckInvalidated = true)}
                >
            </FormGroup>
        </div>
        <div class="col">
            <FormGroup floating label="Target port">
                <input
                    class="form-control"
                    type="number"
                    bind:value={options.port}
                    min="1"
                    max="65535"
                    step="1"
                    onchange={() => (hostKeyCheckInvalidated = true)}
                >
            </FormGroup>
        </div>
    </div>

    {#if $adminPermissions.targetsEdit}
        <div class="mb-3">
            {#if !hostKeyCheckInvalidated}
                <TargetSshHostKeyChecker {id} {options} />
            {:else}
                <Alert color="secondary">
                    Save changes to see the host key validation status
                </Alert>
            {/if}
        </div>
    {/if}
</Section>

<Section title="Authentication" id="authentication">
    <OnboardingHint>
        This is how Warpgate itself will authenticate against the target.
    </OnboardingHint>

    <FormGroup floating label="Username">
        <input
            class="form-control"
            placeholder="Use the currently logged in user's name"
            bind:value={options.username}
        >
    </FormGroup>

    {#if options.auth.kind === 'PublicKey'}
        <OnboardingHint>
            Click the link on the right to see which key you should paste into
            <code>authorized_keys</code>.
        </OnboardingHint>
    {/if}

    <div class="d-flex">
        <FormGroup floating label="Authenticate using" class="w-100">
            <select bind:value={options.auth.kind} class="form-control">
                <option value="PublicKey">Warpgate's own private keys</option>
                <option value="Password">Password</option>
                {#if hasSecretBackends || options.auth.kind === 'Certificate'}
                    <option value="Certificate">
                        Certificate signed by a secret backend's SSH CA
                    </option>
                {/if}
                {#if $serverInfo?.runningOnEc2}
                    <option value="IamRole">IAM Role</option>
                {/if}
            </select>
        </FormGroup>
        {#if options.auth.kind === 'PublicKey'}
            <FormGroup floating label="Key" class="w-100 ms-3">
                <select class="form-control" bind:value={clientKeySelectValue}>
                    <option value="">Use default keys</option>
                    {#each clientKeys as key (key.id)}
                        <option value={key.id}>
                            {key.label}
                            ({key.kind}){key.isDefault ? ' — default' : ''}
                        </option>
                    {/each}
                </select>
            </FormGroup>
            <a
                class="btn btn-link mb-3 d-flex align-items-center"
                href="/@warpgate/admin#/manage/ssh"
                target="_blank"
            >
                <Fa fw icon={faExternalLink} />
            </a>
        {/if}
        {#if options.auth.kind === 'Password'}
            <div class="w-100 ms-3 d-flex align-items-center">
                <SecretRefInput
                    bind:value={options.auth.password}
                    inlineLabel="Password"
                    disabled={!$adminPermissions.targetsEdit}
                    intendedUsage={{
                        kind: 'Target',
                        id,
                        name,
                    }}
                />
            </div>
        {/if}
    </div>

    {#if options.auth.kind === 'Certificate'}
        <CertificateOptions bind:auth={options.auth} />
    {/if}
</Section>

<Section title="Security" id="security">
    <FormGroup floating label="Cryptography level">
        <Input type="select" bind:value={options.cryptoLevel}>
            <option value={SshCryptoLevel.AllowLegacy}>
                Allow legacy algorithms (SHA-1, CBC, 3DES, DSA)
            </option>
            <option value={SshCryptoLevel.Modern}>Modern</option>
            <option value={SshCryptoLevel.PostQuantumOnly}>
                Post-quantum key exchange only
            </option>
        </Input>
    </FormGroup>
    <PostQuantumOverride protocol={PostQuantumTargetProtocol.Ssh} />
    <DurationInput
        label="Inactivity timeout"
        seconds={options.inactivityTimeoutSeconds}
        onChange={v => (options.inactivityTimeoutSeconds = v)}
        class="mb-1"
    />
    <small class="form-text text-muted mb-3 d-block">
        Empty uses the global SSH inactivity timeout, which also caps this
        value.
    </small>
</Section>
