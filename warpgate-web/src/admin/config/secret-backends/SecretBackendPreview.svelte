<script lang="ts">
    import {
        faCertificate,
        faKey,
        faLock,
    } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Badge } from '@sveltestrap/sveltestrap'
    import {
        api,
        type BackendItem,
        type ListingResponse,
        type PreviewRequest,
    } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CollapsibleBlock from 'common/CollapsibleBlock.svelte'
    import { stringifyError } from 'common/errors'
    import Fa from 'svelte-fa'

    interface Props {
        request: () => PreviewRequest
    }

    let { request }: Props = $props()

    let preview = $state<ListingResponse>()
    let previewError = $state<string>()

    // A preview is only valid for the form values that it was made from
    const form = $derived(JSON.stringify(request()))
    $effect(() => {
        void form
        preview = undefined
        previewError = undefined
    })

    async function runPreview() {
        const previewed = form
        preview = undefined
        previewError = undefined
        try {
            const result = await api.previewSecretBackend({
                previewRequest: request(),
            })
            if (previewed === form) {
                preview = result
            }
        } catch (e) {
            const message = await stringifyError(e)
            if (previewed === form) {
                previewError = message
            }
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
</script>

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
    {#if preview.skipped.length}
        <div class="text-warning small">
            No permission to list: {preview.skipped.join(', ')}
        </div>
    {/if}
    {#snippet itemRow(item: BackendItem)}
        <div class="list-group-item d-flex align-items-center gap-2 px-0">
            <Fa fw icon={KIND_ICON[item.kind]} />
            <div class="me-auto">
                <div>{item.name}</div>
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
    {#if allowedItems.length}
        <div class="list-group list-group-flush preview-list mb-2">
            {#each allowedItems as item (item.kind + item.name)}
                {@render itemRow(item)}
            {/each}
        </div>
    {:else}
        <div class="text-muted mb-2">Nothing is allowed by these filters.</div>
    {/if}
    {#if hiddenItems.length}
        <CollapsibleBlock
            label="Hidden by the filters ({hiddenItems.length})"
            persistKey="secret-backend-preview-hidden"
        >
            <div class="list-group list-group-flush preview-list text-muted">
                {#each hiddenItems as item (item.kind + item.name)}
                    {@render itemRow(item)}
                {/each}
            </div>
        </CollapsibleBlock>
    {/if}
{/if}

<style lang="scss">
    .preview-list {
        max-height: 15rem;
        overflow-y: auto;
    }
</style>
