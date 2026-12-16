<script lang="ts">
    import {
        faCertificate,
        faKey,
        faLock,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Badge,
        Button,
        Form,
        FormGroup,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import type {
        AzureCredentials,
        BackendItem,
        BackendType,
        ListingResponse,
        SecretBackend,
        SecretBackendAuth,
        SecretBackendRequest,
    } from 'admin/lib/api'
    import { api } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CollapsibleBlock from 'common/CollapsibleBlock.svelte'
    import { stringifyError } from 'common/errors'
    import InfoBox from 'common/InfoBox.svelte'
    import Fa from 'svelte-fa'
    import FilterListEditor from './FilterListEditor.svelte'

    interface Props {
        isOpen: boolean
        instance?: SecretBackend
        save: (request: SecretBackendRequest) => void
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let validated = $state(false)

    let name = $state('')
    let backendType = $state<BackendType>('vault')
    let address = $state('')
    let namespace = $state('')
    let method: SecretBackendAuth['method'] = $state('Token')
    let mount = $state('')
    let token = $state('')
    let roleId = $state('')
    let secretId = $state('')
    let kubernetesRole = $state('')
    let tlsSkipVerify = $state(false)
    let allowedPaths = $state<string[]>([])
    let allowedTags = $state<string[]>([])
    let preview = $state<ListingResponse>()
    let previewError = $state<string>()
    let azureCredentials: AzureCredentials = $state({ mode: 'ManagedIdentity' })

    const isAzure = $derived(backendType === 'azurekeyvault')

    // Secrets are write-only: blank on edit keeps the stored value, which only
    // exists for the method the backend was saved with.
    const secretStored = $derived(
        isAzure
            ? instance?.auth.method === 'Azure' &&
                  instance.auth.credentials.mode === azureCredentials.mode
            : instance?.auth.method === method,
    )
    const secretPlaceholder = $derived(secretStored ? 'Unchanged' : '')

    function setAzureMode(mode: string) {
        if (mode === 'ServicePrincipal') {
            azureCredentials = {
                mode,
                tenantId: '',
                clientId: '',
                clientSecret: '',
            }
        } else if (mode === 'WorkloadIdentity' || mode === 'DeveloperTools') {
            azureCredentials = { mode }
        } else {
            azureCredentials = { mode: 'ManagedIdentity' }
        }
    }

    function reset() {
        const auth = instance?.auth
        name = instance?.name ?? ''
        backendType = instance?.backendType ?? 'vault'
        address = instance?.address ?? ''
        namespace = instance?.namespace ?? ''
        method = auth && auth.method !== 'Azure' ? auth.method : 'Token'
        mount =
            (auth?.method === 'AppRole' || auth?.method === 'Kubernetes'
                ? auth.mount
                : undefined) ?? ''
        azureCredentials =
            auth?.method === 'Azure'
                ? { ...auth.credentials }
                : { mode: 'ManagedIdentity' }
        token = ''
        roleId = auth?.method === 'AppRole' ? auth.roleId : ''
        secretId = ''
        kubernetesRole = auth?.method === 'Kubernetes' ? auth.role : ''
        tlsSkipVerify = instance?.tlsSkipVerify ?? false
        allowedPaths = [...(instance?.allowedPaths ?? [])]
        allowedTags = [...(instance?.allowedTags ?? [])]
        preview = undefined
        previewError = undefined
    }

    function lines(values: string[]): string[] {
        return values.map(p => p.trim()).filter(p => p)
    }

    function auth(): SecretBackendAuth {
        if (isAzure) {
            return { method: 'Azure', credentials: azureCredentials }
        }
        if (method === 'AppRole') {
            return { method, roleId, secretId, mount: mount || undefined }
        }
        if (method === 'Kubernetes') {
            return { method, role: kubernetesRole, mount: mount || undefined }
        }
        return { method: 'Token', token }
    }

    function request(): SecretBackendRequest {
        return {
            name,
            backendType,
            address,
            namespace: (!isAzure && namespace) || undefined,
            auth: auth(),
            tlsSkipVerify: !isAzure && tlsSkipVerify,
            allowedPaths: lines(allowedPaths),
            allowedTags: lines(allowedTags),
        }
    }

    // Native validation gates submit, so this only runs with a valid form.
    function _save() {
        isOpen = false
        save(request())
    }

    // Lists what the backend would serve with the form as it stands, saved or not
    async function runPreview() {
        preview = undefined
        previewError = undefined
        try {
            preview = await api.previewSecretBackend({
                previewRequest: { id: instance?.id, backend: request() },
            })
        } catch (e) {
            previewError = await stringifyError(e)
        }
    }

    const allowedItems = $derived(preview?.items.filter(i => i.allowed) ?? [])
    const hiddenItems = $derived(preview?.items.filter(i => !i.allowed) ?? [])

    const KIND_LABEL: Record<BackendItem['kind'], string> = {
        secret: 'Secret',
        key: 'Key',
        ssh_role: 'SSH role',
    }

    const KIND_ICON = {
        secret: faLock,
        key: faKey,
        ssh_role: faCertificate,
    } satisfies Record<BackendItem['kind'], unknown>

    function tagBadges(item: BackendItem): string[] {
        return Object.entries(item.tags)
            .map(([k, v]) => (v ? `${k}=${v}` : k))
            .sort()
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal toggle={_cancel} {isOpen} on:open={reset}>
    <Form
        {validated}
        on:submit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalBody>
            <FormGroup floating label="Name">
                <Input
                    type="text"
                    required
                    pattern="[A-Za-z0-9._\-]+"
                    maxlength={64}
                    bind:value={name}
                />
            </FormGroup>
            <FormGroup floating label="Type">
                <Input type="select" bind:value={backendType}>
                    <option value="vault">Vault</option>
                    <option value="openbao">OpenBao</option>
                    <option value="azurekeyvault">Azure Key Vault</option>
                </Input>
            </FormGroup>

            <FormGroup
                floating
                label={isAzure ? 'Vault URL' : 'Address'}
                class="mt-4"
            >
                <Input
                    type="url"
                    required
                    pattern={isAzure ? 'https://.*' : undefined}
                    placeholder={isAzure
                        ? 'https://my-vault.vault.azure.net'
                        : 'https://vault.example.com:8200'}
                    bind:value={address}
                />
            </FormGroup>
            {#if !isAzure}
                <Input
                    type="switch"
                    label="Skip TLS certificate verification"
                    bind:checked={tlsSkipVerify}
                />
            {/if}

            {#if isAzure}
                <FormGroup floating label="Credentials" class="mt-4">
                    <select
                        class="form-select"
                        value={azureCredentials.mode}
                        onchange={e => setAzureMode(e.currentTarget.value)}
                    >
                        <option value="ManagedIdentity">
                            Managed identity
                        </option>
                        <option value="WorkloadIdentity">
                            Workload identity (AKS)
                        </option>
                        <option value="ServicePrincipal">
                            Service principal
                        </option>
                        <option value="DeveloperTools">
                            Azure CLI (development)
                        </option>
                    </select>
                </FormGroup>
                {#if azureCredentials.mode === 'ManagedIdentity'}
                    {@const creds = azureCredentials}
                    <FormGroup
                        floating
                        label="Client ID (blank = system-assigned)"
                    >
                        <input
                            type="text"
                            class="form-control"
                            autocomplete="off"
                            value={creds.clientId ?? ''}
                            oninput={e =>
                                (creds.clientId =
                                    e.currentTarget.value || undefined)}
                        >
                    </FormGroup>
                {:else if azureCredentials.mode === 'WorkloadIdentity'}
                    <InfoBox>
                        Taken from the pod environment: AZURE_TENANT_ID,
                        AZURE_CLIENT_ID and AZURE_FEDERATED_TOKEN_FILE.
                    </InfoBox>
                {:else if azureCredentials.mode === 'ServicePrincipal'}
                    {@const creds = azureCredentials}
                    <FormGroup floating label="Tenant ID">
                        <input
                            type="text"
                            class="form-control"
                            autocomplete="off"
                            required
                            bind:value={creds.tenantId}
                        >
                    </FormGroup>
                    <FormGroup floating label="Client ID">
                        <input
                            type="text"
                            class="form-control"
                            autocomplete="off"
                            required
                            bind:value={creds.clientId}
                        >
                    </FormGroup>
                    <FormGroup floating label="Client secret">
                        <input
                            type="password"
                            class="form-control"
                            autocomplete="off"
                            required={!secretStored}
                            placeholder={secretPlaceholder}
                            bind:value={creds.clientSecret}
                        >
                    </FormGroup>
                {/if}
            {:else}
                <FormGroup floating label="Authentication" class="mt-4">
                    <Input type="select" bind:value={method}>
                        <option value="Token">Token</option>
                        <option value="AppRole">AppRole</option>
                        <option value="Kubernetes">Kubernetes</option>
                    </Input>
                </FormGroup>
                {#if method === 'Token'}
                    <FormGroup floating label="Token">
                        <Input
                            type="password"
                            autocomplete="off"
                            required={!secretStored}
                            placeholder={secretPlaceholder}
                            bind:value={token}
                        />
                    </FormGroup>
                {:else if method === 'AppRole'}
                    <FormGroup floating label="Role ID">
                        <Input type="text" required bind:value={roleId} />
                    </FormGroup>
                    <FormGroup floating label="Secret ID">
                        <Input
                            type="password"
                            autocomplete="off"
                            required={!secretStored}
                            placeholder={secretPlaceholder}
                            bind:value={secretId}
                        />
                    </FormGroup>
                    <FormGroup floating label="Auth mount (default: approle)">
                        <Input type="text" bind:value={mount} />
                    </FormGroup>
                {:else}
                    <FormGroup floating label="Role">
                        <Input
                            type="text"
                            required
                            bind:value={kubernetesRole}
                        />
                    </FormGroup>
                    <FormGroup
                        floating
                        label="Auth mount (default: kubernetes)"
                    >
                        <Input type="text" bind:value={mount} />
                    </FormGroup>
                {/if}

                <FormGroup floating label="Namespace (optional)" class="mt-4">
                    <Input type="text" bind:value={namespace} />
                </FormGroup>
            {/if}

            <FilterListEditor
                bind:values={allowedPaths}
                label={isAzure
                    ? 'Allowed name prefixes (none: any)'
                    : 'Allowed path prefixes (none: any)'}
                placeholder={isAzure
                    ? 'e.g. warpgate-'
                    : 'e.g. secret/warpgate/'}
                addLabel="Add prefix"
            />
            <InfoBox>
                {#if isAzure}
                    Use secret or key names; each covers every version. One list
                    serves both: allowing the key
                    <code>ssh-ca</code>
                    also allows a secret named <code>ssh-ca</code>.
                {:else}
                    Use <code>[mount]/[path]</code>
                    for KV secrets,
                    <code>[mount]/sign/[role]</code>
                    for SSH certificate signing.
                {/if}
            </InfoBox>

            <FilterListEditor
                bind:values={allowedTags}
                label="Allowed tags"
                placeholder="key=value, or key"
                addLabel="Add tag"
            />
            <InfoBox>
                {#if isAzure}
                    A secret or key carrying one of these tags is allowed
                    whatever its name, in addition to the prefixes above.
                {:else}
                    An entry whose KV v2 custom metadata has one of these tags
                    is allowed whatever its path, in addition to the prefixes
                    above. SSH roles have no tags, so only a prefix allows one.
                {/if}
                <strong>
                    Anyone who can edit an item's tags
                    {isAzure
                        ? '(Key Vault Secrets Officer or Crypto Officer)'
                        : '(write access to its custom metadata)'}
                    can make it available through this backend.
                </strong>
            </InfoBox>

            {#if !isAzure &&
                lines(allowedTags).length &&
                !lines(allowedPaths).length}
                <Alert color="warning" class="mt-2 mb-0">
                    SSH roles have no tags. With tags but no path prefix, no SSH
                    target can sign with this backend.
                </Alert>
            {/if}

            <div class="mt-3">
                <AsyncButton color="secondary" click={runPreview}>
                    Preview what is allowed
                </AsyncButton>
            </div>
            {#if previewError}
                <Alert color="danger" class="mt-2">{previewError}</Alert>
            {/if}
            {#if preview?.error}
                <Alert color="warning" class="mt-2">
                    Couldn't list this backend: {preview.error}
                </Alert>
            {:else if preview}
                <div class="text-muted small mt-3">
                    {allowedItems.length}
                    allowed, {hiddenItems.length} hidden
                    {#if preview.truncated}
                        (list cut short; more items exist)
                    {/if}
                </div>
                {#snippet itemRow(item: BackendItem)}
                    <div
                        class="list-group-item d-flex align-items-center gap-2 px-0"
                    >
                        <Fa fw icon={KIND_ICON[item.kind]} />
                        <div class="me-auto">
                            <div>{item.name}</div>
                            <small class="text-muted"
                                >{KIND_LABEL[item.kind]}</small
                            >
                        </div>
                        {#each tagBadges(item) as tag (tag)}
                            <Badge color="secondary">{tag}</Badge>
                        {/each}
                        {#if !item.enabled}
                            <Badge color="warning">Disabled or expired</Badge>
                        {/if}
                    </div>
                {/snippet}
                {#if allowedItems.length}
                    <div class="list-group list-group-flush preview-list mb-2">
                        {#each allowedItems as item (item.kind + item.name)}
                            {@render itemRow(item)}
                        {/each}
                    </div>
                {:else}
                    <div class="text-muted mb-2">
                        Nothing is allowed by these filters.
                    </div>
                {/if}
                {#if hiddenItems.length}
                    <CollapsibleBlock
                        label="Hidden by the filters ({hiddenItems.length})"
                        persistKey="secret-backend-preview-hidden"
                    >
                        <div
                            class="list-group list-group-flush preview-list text-muted"
                        >
                            {#each hiddenItems as item (item.kind + item.name)}
                                {@render itemRow(item)}
                            {/each}
                        </div>
                    </CollapsibleBlock>
                {/if}
            {/if}
        </ModalBody>

        <ModalFooter>
            <Button
                type="submit"
                color="primary"
                class="modal-button"
                on:click={() => (validated = true)}
            >
                Save
            </Button>
            <Button class="modal-button" color="secondary" on:click={_cancel}>
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>

<style lang="scss">
    .preview-list {
        max-height: 15rem;
        overflow-y: auto;
    }
</style>
