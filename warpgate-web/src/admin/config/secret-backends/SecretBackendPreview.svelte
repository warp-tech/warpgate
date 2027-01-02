<script lang="ts">
    import {
        faCertificate,
        faKey,
        faLock,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Badge,
        Button,
        Modal,
        ModalBody,
        ModalFooter,
        ModalHeader,
    } from '@sveltestrap/sveltestrap'
    import {
        api,
        type BackendItem,
        type ListingResponse,
        type SecretBackendTestRequest,
    } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CollapsibleBlock from 'common/CollapsibleBlock.svelte'
    import { stringifyError } from 'common/errors'
    import Fa from 'svelte-fa'

    interface Props {
        request: () => SecretBackendTestRequest
        error: string | null
    }

    let { request, error = $bindable() }: Props = $props()

    let preview = $state<ListingResponse>()

    async function runTest() {
        error = null
        try {
            const result = await api.testSecretBackend({
                secretBackendTestRequest: request(),
            })
            if (result.error) {
                error = `Couldn't list this backend: ${result.error}`
            } else {
                preview = result
            }
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function close() {
        preview = undefined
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
</script>

<AsyncButton type="button" color="secondary" click={runTest}>
    Test
</AsyncButton>
{#snippet itemRow(item: BackendItem)}
    <div class="list-group-item d-flex align-items-center gap-2 px-0">
        <Fa fw icon={KIND_ICON[item.kind]} />
        <div class="w-100 d-flex align-items-center flex-wrap">
            <div class="me-auto">{item.name}</div>
            <small class="text-muted">{KIND_LABEL[item.kind]}</small>
        </div>
        {#each tagBadges(item) as tag (tag)}
            <Badge color="secondary">{tag}</Badge>
        {/each}
        {#if !item.enabled}
            <Badge color="warning">Disabled or expired</Badge>
        {/if}
    </div>
{/snippet}

{#if preview}
    <Modal isOpen toggle={close} size="lg" scrollable>
        <ModalBody>
            <div class="text-muted small">
                {allowedItems.length}
                allowed, {hiddenItems.length} hidden
                {#if preview.truncated}
                    (list cut short; more items exist)
                {/if}
            </div>
            {#if preview.skipped.length}
                <div class="text-warning small">
                    No permission to list: {preview.skipped.join(', ')}
                </div>
            {/if}
            {#if allowedItems.length}
                <div class="list-group list-group-flush mb-2">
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
                    <div class="list-group list-group-flush text-muted">
                        {#each hiddenItems as item (item.kind + item.name)}
                            {@render itemRow(item)}
                        {/each}
                    </div>
                </CollapsibleBlock>
            {/if}
        </ModalBody>
        <ModalFooter>
            <Button
                type="button"
                color="secondary"
                class="modal-button"
                onclick={close}
            >
                Close
            </Button>
        </ModalFooter>
    </Modal>
{/if}
