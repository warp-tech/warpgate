<script lang="ts">
    import { Alert, Badge, Button, Tooltip } from '@sveltestrap/sveltestrap'
    import {
        api,
        type SSHClientKey,
        type SSHClientKeyKind,
        type SSHKnownHost,
    } from 'admin/lib/api'
    import ManagedObjectStatus from 'admin/lib/ManagedObjectStatus.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import { stringifyError } from 'common/errors'
    import InfoBox from 'common/InfoBox.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { isSecretRef } from 'common/SecretRefInput.svelte'
    import ClientKeyModal from './ClientKeyModal.svelte'
    import GenerateClientKeyModal from './GenerateClientKeyModal.svelte'

    let error: string | undefined = $state()
    let knownHosts: SSHKnownHost[] | undefined = $state()
    let clientKeys: SSHClientKey[] | undefined = $state()
    let keyModalOpen = $state(false)
    let editingKey: SSHClientKey | undefined = $state()
    let generateModalOpen = $state(false)

    async function load() {
        clientKeys = await api.getSshOwnKeys()
        if ($adminPermissions.configEdit) {
            knownHosts = await api.getSshKnownHosts()
        }
    }

    load().catch(async e => {
        error = await stringifyError(e)
    })

    async function run(action: () => Promise<unknown>) {
        error = undefined
        try {
            await action()
            await load()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function openImportKey() {
        editingKey = undefined
        keyModalOpen = true
    }

    function openEditKey(key: SSHClientKey) {
        editingKey = key
        keyModalOpen = true
    }

    function saveKey(label: string, secretKey: string, isDefault: boolean) {
        const key = editingKey
        run(async () => {
            if (key) {
                await api.updateSshOwnKey({
                    id: key.id,
                    updateSSHClientKeyRequest: { label, isDefault },
                })
                return
            }
            if (isSecretRef(secretKey)) {
                await api.importSshOwnKeyReference({
                    importSshClientKeyReferenceRequest: {
                        label,
                        reference: secretKey,
                        isDefault,
                    },
                })
                return
            }
            await api.importSshOwnKey({
                importSshClientKeyRequest: { label, secretKey, isDefault },
            })
        })
    }

    function generateKey(label: string, kind: SSHClientKeyKind) {
        run(async () => {
            await api.generateSshOwnKey({
                generateSSHClientKeyRequest: { label, kind },
            })
        })
    }

    async function deleteKey(key: SSHClientKey) {
        await run(() => api.deleteSshOwnKey(key))
    }

    async function deleteHost(host: SSHKnownHost) {
        await run(() => api.deleteSshKnownHost(host))
    }
</script>

<div class="page-summary-bar">
    <h1>SSH keys</h1>
    <div class="d-flex gap-2 ms-auto">
        {#if $adminPermissions.sshKeysCreate}
            <Button color="primary" onclick={() => (generateModalOpen = true)}>
                Generate
            </Button>
            <Button color="secondary" onclick={openImportKey}> Import </Button>
        {/if}
    </div>
</div>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

{#if clientKeys}
    <OnboardingHint>
        These are Warpgate's internal SSH private keys that it uses to connect
        to SSH targets. You can import your existing private keys if needed.
    </OnboardingHint>

    <InfoBox>
        Add one of these keys to the targets'
        <code>authorized_keys</code>
        files
    </InfoBox>

    <div class="list-group list-group-flush">
        {#each clientKeys as key (key.id)}
            <div class="list-group-item px-0">
                <div class="d-flex align-items-center gap-2 mb-2">
                    <strong>{key.label}</strong>
                    {#if key.isDefault}
                        <Badge color="primary">Default</Badge>
                    {/if}
                    {#if key.secretBackend}
                        <Tooltip target="keyRow-{key.id}">
                            Private key will be loaded from the secret backend
                            on use
                        </Tooltip>
                        <Badge color="info" id="keyRow-{key.id}">
                            {key.secretBackend}
                        </Badge>
                    {/if}
                    <ManagedObjectStatus
                        class="ms-auto"
                        provider={key.provider}
                        release={async () => {
                            await api.releaseSshOwnKey(key)
                            await load()
                        }}
                    />
                    {#if !key.provider}
                        {#if $adminPermissions.sshKeysEdit}
                            <Button
                                class="ms-auto"
                                color="link px-0"
                                onclick={e => {
                                    e.preventDefault()
                                    openEditKey(key)
                                }}
                            >
                                Edit
                            </Button>
                        {/if}
                        {#if $adminPermissions.sshKeysDelete}
                            <Button
                                class={$adminPermissions.sshKeysEdit
                                    ? 'ms-3'
                                    : 'ms-auto'}
                                color="link px-0"
                                onclick={e => {
                                    e.preventDefault()
                                    deleteKey(key)
                                }}
                            >
                                Delete
                            </Button>
                        {/if}
                    {/if}
                </div>
                <CopyableTextArea label="Public key" value={key.publicKey} />
            </div>
        {/each}
    </div>
{/if}

{#if keyModalOpen}
    <ClientKeyModal
        bind:isOpen={keyModalOpen}
        instance={editingKey}
        save={saveKey}
    />
{/if}

{#if generateModalOpen}
    <GenerateClientKeyModal
        bind:isOpen={generateModalOpen}
        save={generateKey}
    />
{/if}

<div class="mb-3"></div>
{#if knownHosts}
    {#if knownHosts.length}
        <h2>Known hosts: {knownHosts.length}</h2>
    {:else}
        <h2>No known hosts</h2>
    {/if}
    <div class="list-group list-group-flush">
        {#each knownHosts as host (host.id)}
            <div class="list-group-item">
                <div class="d-flex">
                    <strong> {host.host}:{host.port} </strong>

                    <Button
                        class="ms-auto"
                        color="link px-0"
                        onclick={e => {
                            e.preventDefault()
                            deleteHost(host)
                        }}
                        disabled={!$adminPermissions.configEdit}
                    >
                        Delete
                    </Button>
                </div>
                <pre>{host.keyType} {host.keyBase64}</pre>
            </div>
        {/each}
    </div>
{/if}

<style lang="scss">
    pre {
        word-break: break-word;
        white-space: normal;
    }
</style>
