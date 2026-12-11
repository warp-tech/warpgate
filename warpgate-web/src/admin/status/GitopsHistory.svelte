<script lang="ts">
    import { api, type DryRun, type GitopsHistoryLatest } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type LoadOptions } from 'common/ItemList.svelte'
    import Loadable from 'common/Loadable.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { reloadServerInfo } from 'gateway/lib/store'
    import { from } from 'rxjs'
    import { link } from 'svelte-spa-router'
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import 'ui/layout.css'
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

<div class="wg-page-narrow">
    <div class="wg-page-head">
        <h1>GitOps</h1>
    </div>

    <GitopsDryRunModal
        bind:dryRun={dryRunResult}
        sync={() => sync(false, dryRunYaml)}
    />

    {#if error}
        <Callout tone="danger">{error}</Callout>
    {/if}

    {#key gen}
        <Loadable promise={loadLatest()}>
            {#snippet children(current)}
                {#if current.latest || current.latestSuccess}
                    <h2>Current revision</h2>
                {/if}
                {#if current.latest}
                    <div class="entry">
                        <GitopsSyncEntry item={current.latest} />
                    </div>
                {/if}
                {#if current.latestSuccess &&
                    current.latestSuccess.id !== current.latest?.id}
                    <div class="entry">
                        <GitopsSyncEntry item={current.latestSuccess} />
                    </div>
                {/if}
            {/snippet}
        </Loadable>

        <h2>History</h2>
        <ItemList {load} pageSize={100}>
            {#snippet item(item)}
                <div class="entry">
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
                <a class="btn btn-secondary" href="/config/gitops" use:link>
                    Configure
                </a>
            {/if}
        {/snippet}
        {#snippet children()}
            {#if $adminPermissions.gitopsManage}
                <input
                    type="file"
                    accept=".yaml,.yml"
                    hidden
                    bind:this={fileInput}
                    onchange={dryRunFile}
                >
                <Button variant="ghost" onclick={() => fileInput?.click()}>
                    Dry run a file
                </Button>
                <Button click={() => dryRun()}>Dry run</Button>
                <Button variant="primary" click={() => sync()}>
                    Sync now
                </Button>
            {/if}
        {/snippet}
    </StickyActionBar>
</div>

<style>
    .entry {
        padding: var(--wg-space-md) 0;
        border-bottom: var(--wg-border-width) solid var(--wg-border);
    }
</style>
