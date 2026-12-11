<script lang="ts">
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import Input from 'ui/Input.svelte'
    import 'ui/layout.css'
    import {
        api,
        KubernetesImpersonation,
        RdpTargetCompression,
        RdpTlsSecurity,
        SshCryptoLevel,
        type TargetGroup,
        type TargetOptions,
        TlsMode,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { DEFAULT_PORTS } from 'admin/lib/targetAddress'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { TargetKind } from 'gateway/lib/api'
    import { onMount } from 'svelte'
    import { replace } from 'svelte-spa-router'
    import Select from 'ui/Select.svelte'

    interface Props {
        params: { kind: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let name = $state('')
    let groups: TargetGroup[] = $state([])
    // ui/Select carries strings, so "no group" is '' here and is converted
    // back to undefined at submit — the API distinguishes the two.
    let selectedGroupId = $state('')

    async function create() {
        try {
            const options: TargetOptions | undefined = {
                Ssh: {
                    kind: TargetKind.Ssh,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Ssh,
                    // Accounts are added on the target's page (Accounts), and
                    // assigned to users in Access Control.
                    username: '',
                    allowInsecureAlgos: false,
                    cryptoLevel: SshCryptoLevel.Modern,
                    auth: {
                        kind: 'PublicKey' as const,
                    },
                },
                Http: {
                    kind: TargetKind.Http,
                    url: 'http://192.168.0.1',
                    tls: {
                        mode: TlsMode.Preferred,
                        verify: true,
                    },
                    headers: {},
                },
                MySql: {
                    kind: TargetKind.MySql,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.MySql,
                    tls: {
                        mode: TlsMode.Required,
                        verify: true,
                    },
                    username: '',
                    auth: {
                        kind: 'Password' as const,
                        password: '',
                    },
                },
                Postgres: {
                    kind: TargetKind.Postgres,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Postgres,
                    tls: {
                        mode: TlsMode.Required,
                        verify: true,
                    },
                    username: '',
                    protocolVersion: '3.2' as const,
                    auth: {
                        kind: 'Password' as const,
                        password: '',
                    },
                },
                Kubernetes: {
                    kind: TargetKind.Kubernetes,
                    clusterUrl: 'https://kubernetes.example.com:6443',
                    tls: {
                        mode: TlsMode.Preferred,
                        verify: true,
                    },
                    auth: {
                        kind: 'Certificate' as const,
                        certificate: '',
                        privateKey: '',
                    },
                    impersonation: KubernetesImpersonation.Off,
                },
                Vnc: {
                    kind: TargetKind.Vnc,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Vnc,
                    auth: {
                        kind: 'None' as const,
                    },
                },
                Rdp: {
                    kind: TargetKind.Rdp,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Rdp,
                    username: '',
                    auth: {
                        kind: 'Password' as const,
                        password: '',
                    },
                    verifyTls: false,
                    interactiveLogon: false,
                    tlsSecurity: RdpTlsSecurity.Tls12,
                    compression: RdpTargetCompression.Remotefx,
                },
            }[params.kind]
            if (!options) {
                return
            }
            const target = await api.createTarget({
                targetDataRequest: {
                    name,
                    options,
                    groupId: selectedGroupId || undefined,
                    requireApproval: false,
                    ticketRequestsDisabled: false,
                    ticketRequireApproval: false,
                },
            })
            replace(`/config/targets/${target.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    onMount(async () => {
        try {
            groups = await api.listTargetGroups()
        } catch (err) {
            error = await stringifyError(err)
        }
    })
</script>

<PermissionGate
    perm="targetsCreate"
    message="You have no permission to manage targets."
>
    <div class="wg-page-narrow">
        <div class="wg-page-head">
            <h1>Add a target</h1>
        </div>

        {#if error}
            <div class="notice">
                <Callout tone="danger" title="Could not create the target">
                    {error}
                </Callout>
            </div>
        {/if}

        <OnboardingHint>Your users will see this name</OnboardingHint>

        <form
            class="wg-field-stack"
            onsubmit={e => {
                e.preventDefault()
                create()
            }}
        >
            <Input label="Name" required autofocus bind:value={name} />

            {#if groups.length > 0}
                <Select
                    label="Group"
                    bind:value={selectedGroupId}
                    options={[
                        { value: '', label: 'No group' },
                        ...groups.map(g => ({ value: g.id, label: g.name })),
                    ]}
                />
            {/if}

            <div class="actions">
                <Button
                    variant="primary"
                    type="submit"
                    disabled={!name.trim()}
                    click={create}
                >
                    Create target
                </Button>
            </div>
        </form>
    </div>
</PermissionGate>

<style>
    .notice {
        margin-bottom: var(--wg-space-lg);
    }

    .actions {
        display: flex;
        justify-content: flex-end;
    }
</style>
