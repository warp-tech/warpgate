<script lang="ts">
    import { Alert, Button } from '@sveltestrap/sveltestrap'
    import { api, type DryRun, type GitopsHistoryLatest } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type LoadOptions } from 'common/ItemList.svelte'
    import Loadable from 'common/Loadable.svelte'
    import { link } from 'common/link'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { reloadServerInfo } from 'gateway/lib/store'
    import { from } from 'rxjs'
    import GitopsDryRunModal from './GitopsDryRunModal.svelte'
    import GitopsSyncEntry from './GitopsSyncEntry.svelte'

    let error: string | undefined = $state()
    let gen = $state(0)
    let dryRunResult: DryRun | undefined = $state()
    // The file of the open dry run, which its "Sync now" then applies
    let dryRunYaml: string | undefined = $state()
    let fileInput: HTMLInputElement | undefined = $state()

    async function loadLatest(): Promise<GitopsHistoryLatest> {
        return api.getGitopsHistoryLatest()
    }

    function load(opt: LoadOptions) {
        return from(
            api.getGitopsHistory({ offset: opt.offset, limit: opt.limit }),
        )
    }

    async function sync(forcePrune = false, yaml?: string): Promise<void> {
        error = undefined
        try {
            const outcome = await api.syncGitops({
                syncGitopsRequest: { forcePrune, yaml },
            })
            if (
                !forcePrune &&
                outcome.needsForce &&
                confirm(
                    `This sync would delete more than half (${outcome.stats?.guarded}) of all managed objects. Sync anyway?`,
                )
            ) {
                await sync(true, yaml)
            }
        } catch (err) {
            error = await stringifyError(err)
        }
        gen++
        await reloadServerInfo()
    }

    async function dryRun(yaml?: string): Promise<void> {
        error = undefined
        try {
            dryRunResult = await api.dryRunGitops({
                syncGitopsRequest: { yaml },
            })
            dryRunYaml = yaml
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function dryRunFile(): Promise<void> {
        const file = fileInput?.files?.[0]
        if (!fileInput || !file) {
            return
        }
        // Lets the same file be picked again after it was edited
        fileInput.value = ''
        await dryRun(await file.text())
    }
</script>

<div class="page-summary-bar">
    <h1>gitops</h1>
</div>

<GitopsDryRunModal
    bind:dryRun={dryRunResult}
    sync={() => sync(false, dryRunYaml)}
/>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

{#key gen}
    <Loadable promise={loadLatest()}>
        {#snippet children(state)}
            {#if state.latest || state.latestSuccess}
                <h2>Current revision</h2>
            {/if}
            {#if state.latest}
                <GitopsSyncEntry item={state.latest} />
                <div class="mb-4"></div>
            {/if}
            {#if state.latestSuccess &&
                state.latestSuccess.id !== state.latest?.id}
                <GitopsSyncEntry item={state.latestSuccess} />
                <div class="mb-4"></div>
            {/if}
        {/snippet}
    </Loadable>

    <h2>History</h2>
    <ItemList {load} pageSize={100}>
        {#snippet item(item)}
            <div class="list-group-item px-0">
                <GitopsSyncEntry {item} />
            </div>
        {/snippet}
        {#snippet empty()}
            <EmptyState
                title="No syncs yet"
                hint="Set a source in GitOps settings"
            />
        {/snippet}
    </ItemList>
{/key}

<StickyActionBar>
    {#snippet start()}
        {#if $adminPermissions.gitopsManage}
            <a
                class="btn btn-secondary me-auto"
                href="/config/gitops"
                {@attach link}
            >
                Configure
            </a>
        {/if}
    {/snippet}
    {#snippet children()}
        {#if $adminPermissions.gitopsManage}
            <input
                type="file"
                accept=".yaml,.yml"
                class="d-none"
                bind:this={fileInput}
                onchange={dryRunFile}
            >
            <Button color="link" onclick={() => fileInput?.click()}>
                Dry run a file
            </Button>
            <AsyncButton color="secondary" click={() => dryRun()}>
                Dry run
            </AsyncButton>
            <AsyncButton color="primary" click={() => sync()}>
                Sync now
            </AsyncButton>
        {/if}
    {/snippet}
</StickyActionBar>
