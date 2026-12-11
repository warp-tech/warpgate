<script lang="ts">
    /**
     * Kubernetes target options — part of screen 4f.
     *
     * The certificate and private key use Textarea rather than Input,
     * deliberately: PEM blocks are multi-line and an operator needs to see
     * enough of one to confirm they pasted the right thing. They render in the
     * mono face for the same reason the rest of the machine data does.
     *
     * These were hand-rolled textareas when 4f landed. The fork check later
     * found the same markup and the same CSS in PublicKeyCredentialModal, so
     * both moved onto the ui/Textarea primitive.
     */
    import {
        KubernetesImpersonation,
        PostQuantumTargetProtocol,
        type TargetOptionsTargetKubernetesOptions,
    } from 'admin/lib/api'
    import { serverInfo } from 'gateway/lib/store'
    import { adminPermissions } from 'admin/lib/store'
    import InfoBox from 'common/InfoBox.svelte'
    import SecretRefInput from 'common/SecretRefInput.svelte'
    import Input from 'ui/Input.svelte'
    import Select from 'ui/Select.svelte'
    import Textarea from 'ui/Textarea.svelte'
    import TlsConfiguration from '../TlsConfiguration.svelte'

    interface Props {
        options: TargetOptionsTargetKubernetesOptions
    }

    let { options = $bindable() }: Props = $props()

    const IMPERSONATION = [
        {
            value: KubernetesImpersonation.Off,
            label: 'Off (strip client headers)',
        },
        {
            value: KubernetesImpersonation.AllowAll,
            label: 'Allow all (forward client headers as-is)',
        },
        {
            value: KubernetesImpersonation.WarpgateUsername,
            label: 'Auto-impersonate under Warpgate username',
        },
    ]

    const authOptions = $derived([
        { value: 'Certificate', label: 'Client certificate' },
        { value: 'Token', label: 'Bearer token' },
        ...($serverInfo?.runningOnEc2
            ? [{ value: 'IamRole', label: 'IAM role' }]
            : []),
    ])
</script>

<h5>Connection</h5>

<Input
    label="Cluster URL"
    mono
    placeholder="https://kubernetes.example.com:6443"
    bind:value={options.clusterUrl}
/>

<h5>Authentication</h5>

<Select
    label="Authentication type"
    options={authOptions}
    bind:value={options.auth.kind}
/>

{#if options.auth.kind === 'Certificate'}
    <div class="pem">
        <Textarea
            label="Client certificate"
            id="k8s-cert"
            rows={10}
            placeholder="-----BEGIN CERTIFICATE-----"
            bind:value={options.auth.certificate}
        />
    </div>
    <div class="pem">
        <Textarea
            label="Client private key"
            id="k8s-key"
            rows={7}
            placeholder="-----BEGIN RSA PRIVATE KEY-----"
            bind:value={options.auth.privateKey}
        />
    </div>
{/if}

{#if options.auth.kind === 'Token'}
    <SecretRefInput
        bind:value={options.auth.token}
        inlineLabel="Bearer token"
        disabled={!$adminPermissions.targetsEdit}
    />
{/if}

<Select
    label="Impersonate-* headers"
    options={IMPERSONATION}
    bind:value={options.impersonation}
/>

{#if options.impersonation === KubernetesImpersonation.AllowAll}
    <InfoBox variant="warning">
        Lets users act under any identity the target credential can impersonate.
    </InfoBox>
{/if}
{#if options.impersonation === KubernetesImpersonation.WarpgateUsername}
    <InfoBox>
        Sets Impersonate-User to the user's username. The target credential
        needs the impersonate RBAC verb.
    </InfoBox>
{/if}

<h5>Transport</h5>

<TlsConfiguration
    bind:value={options.tls}
    subject="this cluster"
    protocol={PostQuantumTargetProtocol.Kubernetes}
/>

<style>
    h5 {
        margin: var(--wg-space-xl) 0 var(--wg-space-md);
        font: var(--wg-text-label-md);
        color: var(--wg-text-muted);
    }

    h5:first-child {
        margin-top: 0;
    }

    .pem {
        margin-bottom: var(--wg-space-lg);
    }
</style>
