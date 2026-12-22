<script lang="ts">
    import { FormGroup } from '@sveltestrap/sveltestrap'
    import {
        KubernetesImpersonation,
        PostQuantumTargetProtocol,
        type TargetOptionsTargetKubernetesOptions,
    } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import InfoBox from 'common/InfoBox.svelte'
    import SecretRefInput from 'common/SecretRefInput.svelte'
    import { serverInfo } from 'gateway/lib/store'
    import TlsConfiguration from '../../../TlsConfiguration.svelte'

    interface Props {
        id: string
        name: string
        options: TargetOptionsTargetKubernetesOptions
    }

    let { id, name, options = $bindable() }: Props = $props()
</script>

<Section title="Connection" id="connection">
    <FormGroup floating label="Cluster URL">
        <input
            class="form-control"
            bind:value={options.clusterUrl}
            placeholder="https://kubernetes.example.com:6443"
        >
    </FormGroup>
    <TlsConfiguration
        bind:value={options.tls}
        protocol={PostQuantumTargetProtocol.Kubernetes}
    />
</Section>

<Section title="Authentication" id="authentication">
    <FormGroup floating label="Auth Type">
        <select class="form-control" bind:value={options.auth.kind}>
            <option value="Certificate">Certificate</option>
            <option value="Token">Token</option>
            {#if $serverInfo?.runningOnEc2}
                <option value="IamRole">IAM Role</option>
            {/if}
        </select>
    </FormGroup>

    {#if options.auth.kind === 'Certificate'}
        <FormGroup floating label="Client Certificate">
            <textarea
                class="form-control"
                style="height: 18rem;"
                bind:value={options.auth.certificate}
                placeholder="-----BEGIN CERTIFICATE-----"
            ></textarea>
        </FormGroup>
        <FormGroup floating label="Client Private Key">
            <textarea
                class="form-control"
                style="height: 12rem;"
                bind:value={options.auth.privateKey}
                placeholder="-----BEGIN RSA PRIVATE KEY-----"
            ></textarea>
        </FormGroup>
    {/if}

    {#if options.auth.kind === 'Token'}
        <SecretRefInput
            bind:value={options.auth.token}
            inlineLabel="Bearer Token"
            disabled={!$adminPermissions.targetsEdit}
            intendedUsage={{
                kind: 'Target',
                id,
                name,
            }}
        />
    {/if}

    <FormGroup floating label="Impersonate-* headers">
        <select class="form-control" bind:value={options.impersonation}>
            <option value={KubernetesImpersonation.Off}>
                Off (strip client headers)
            </option>
            <option value={KubernetesImpersonation.AllowAll}>
                Allow all (forward client headers as-is)
            </option>
            <option value={KubernetesImpersonation.WarpgateUsername}>
                Auto-impersonate under Warpgate username
            </option>
            <option value={KubernetesImpersonation.WarpgateUsernameAndRoles}>
                Auto-impersonate under Warpgate username and roles
            </option>
            <option
                value={KubernetesImpersonation.WarpgateUsernameAndSsoGroups}
            >
                Auto-impersonate under Warpgate username and SSO groups
            </option>
        </select>
    </FormGroup>
    {#if options.impersonation === KubernetesImpersonation.AllowAll}
        <InfoBox variant="warning">
            Lets users act under any identity the target credential can
            impersonate.
        </InfoBox>
    {/if}
    {#if options.impersonation === KubernetesImpersonation.WarpgateUsername}
        <InfoBox>
            Sets Impersonate-User to the user's username. The target credential
            needs the impersonate RBAC verb.
        </InfoBox>
    {/if}
    {#if options.impersonation ===
        KubernetesImpersonation.WarpgateUsernameAndRoles}
        <InfoBox>
            Sets Impersonate-User to the Warpgate username and Impersonate-Group
            to each of the user's roles. The target credential needs the
            impersonate RBAC verb on users and groups.
        </InfoBox>
    {/if}
    {#if options.impersonation ===
        KubernetesImpersonation.WarpgateUsernameAndSsoGroups}
        <InfoBox>
            Sets Impersonate-User to the Warpgate username and Impersonate-Group
            to each SSO group that earned the user one of their roles, as of
            their last SSO login. The target credential needs the impersonate
            RBAC verb on users and groups.
        </InfoBox>
    {/if}
</Section>
