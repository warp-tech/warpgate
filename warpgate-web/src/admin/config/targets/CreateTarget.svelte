<script lang="ts">
    import { Alert, Button, Form, FormGroup } from '@sveltestrap/sveltestrap'
    import {
        api,
        KubernetesImpersonation,
        RdpTargetCompression,
        RdpTlsSecurity,
        SshCryptoLevel,
        TagKind,
        type TargetGroup,
        type TargetOptions,
        TlsMode,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import TagsEditor from 'admin/lib/TagsEditor.svelte'
    import type { Tags } from 'admin/lib/tags'
    import { DEFAULT_PORTS } from 'admin/lib/targetAddress'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { TargetKind } from 'gateway/lib/api'
    import { onMount } from 'svelte'
    import { replace } from 'svelte-spa-router'

    interface Props {
        params: { kind: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let name = $state('')
    let tags: Tags | undefined = $state()
    let tagsInvalid = $state(false)
    let groups: TargetGroup[] = $state([])
    let selectedGroupId: string | undefined = $state()

    async function create() {
        if (tagsInvalid) {
            return
        }
        try {
            const options: TargetOptions | undefined = {
                Ssh: {
                    kind: TargetKind.Ssh,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Ssh,
                    username: 'root',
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
                    username: 'root',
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
                    username: 'postgres',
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
                    username: 'Administrator',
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
                    groupId: selectedGroupId,
                    tags,
                    requireApproval: false,
                    ticketRequestsDisabled: false,
                    ticketRequireApproval: false,
                },
            })
            replace(`/manage/targets/${target.id}`)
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
    <div>
        {#if error}
            <Alert color="danger">{error}</Alert>
        {/if}

        <div class="page-summary-bar">
            <h1>add a target</h1>
        </div>

        <OnboardingHint>Your users will see this name</OnboardingHint>

        <div>
            <Form
                on:submit={e => {
                    create()
                    e.preventDefault()
                }}
            >
                <!-- Defualt button for key handling -->
                <Button class="d-none" type="submit"></Button>

                <FormGroup floating label="Name">
                    <!-- svelte-ignore a11y_autofocus -->
                    <input
                        class="form-control"
                        autofocus
                        required
                        bind:value={name}
                    >
                </FormGroup>

                {#if groups.length > 0}
                    <FormGroup floating label="Group">
                        <select
                            class="form-control"
                            bind:value={selectedGroupId}
                        >
                            <option value={undefined}>No group</option>
                            {#each groups as group (group.id)}
                                <option value={group.id}>{group.name}</option>
                            {/each}
                        </select>
                    </FormGroup>
                {/if}

                <div class="mb-3">
                    <TagsEditor
                        kind={TagKind.Target}
                        bind:tags
                        bind:invalid={tagsInvalid}
                    />
                </div>

                <Button color="primary" type="submit" disabled={tagsInvalid}>
                    Create target
                </Button>
            </Form>
        </div>
    </div>
</PermissionGate>
