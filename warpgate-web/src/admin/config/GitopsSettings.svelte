<script lang="ts">
    import { faBook } from '@fortawesome/free-solid-svg-icons'
    import {
        api,
        type DryRun,
        type GitopsSource,
        type ParameterUpdate,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import DurationInput from 'common/DurationInput.svelte'
    import { stringifyError } from 'common/errors'
    import { downloadBlob } from 'common/helpers'
    import Loadable from 'common/Loadable.svelte'
    import SecretRefInput from 'common/SecretRefInput.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { reloadServerInfo } from 'gateway/lib/store'
    import Fa from 'svelte-fa'
    import { link } from 'svelte-spa-router'
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import Input from 'ui/Input.svelte'
    import Select from 'ui/Select.svelte'
    import Toggle from 'ui/Toggle.svelte'
    import 'ui/layout.css'
    import GitopsSourceCheck from './GitopsSourceCheck.svelte'

    let source: GitopsSource | undefined = $state()
    let intervalSeconds: number | undefined = $state()
    let syncOnStartup = $state(true)
    let prune = $state(false)
    let webhookSecretSet = $state(false)
    let gitPasswordSet = $state(false)
    // The URL the stored password belongs to: the server drops it for any other
    let storedUrl: string | undefined = $state()

    // undefined keeps the stored secret, null removes it
    let webhookSecret: string | null | undefined = $state()
    // Clear was clicked: an emptied input stays null rather than reverting to "keep"
    let webhookCleared = $state(false)
    // A generated secret is shown, so it can be copied to the git host
    let webhookGenerated = $state(false)
    const webhookTooShort = $derived(
        !!webhookSecret && webhookSecret.length < 16,
    )

    // What a sync of the saved source would do, checked after each save
    let check: Promise<DryRun> | undefined = $state()

    let formEl: HTMLFormElement | undefined = $state()
    let formValid = $state(true)
    let error: string | undefined = $state()

    const webhookUrl = `${location.origin}/@warpgate/api/gitops/webhook`

    const SOURCE_KINDS = [
        { value: '', label: 'None (API submission only)' },
        { value: 'Git', label: 'Git repository' },
        { value: 'Directory', label: 'Local directory' },
    ]

    async function load() {
        const parameters = await api.getParameters({})
        source = parameters.gitopsSource
        intervalSeconds = parameters.gitopsSyncIntervalSeconds
        syncOnStartup = parameters.gitopsSyncOnStartup
        prune = parameters.gitopsPrune
        webhookSecretSet = parameters.gitopsWebhookSecretSet
        gitPasswordSet = parameters.gitopsGitPasswordSet
        storedUrl =
            parameters.gitopsSource?.kind === 'Git'
                ? parameters.gitopsSource.url
                : undefined
    }

    const initPromise = load()

    let gitPasswordKept = $derived(
        gitPasswordSet &&
            source?.kind === 'Git' &&
            !source.password &&
            source.url === storedUrl,
    )
    let gitPasswordDropped = $derived(
        gitPasswordSet &&
            source?.kind === 'Git' &&
            !source.password &&
            source.url !== storedUrl,
    )

    function setKind(kind: string): void {
        source =
            kind === 'Git'
                ? { kind: 'Git', url: '', reference: 'main' }
                : kind === 'Directory'
                  ? { kind: 'Directory', path: '' }
                  : undefined
    }

    function refreshValidity() {
        formValid = formEl?.checkValidity() ?? false
    }

    const inputValue = (e: Event) => (e.currentTarget as HTMLInputElement).value

    // Runs after the DOM update, so fields shown for a new source kind count
    $effect(() => {
        void source?.kind
        if (formEl) {
            refreshValidity()
        }
    })

    async function save() {
        error = undefined
        try {
            // A cleared field must go out as null: undefined keeps the stored value
            const parameterUpdate = {
                gitopsSource: source ?? null,
                gitopsSyncIntervalSeconds: intervalSeconds ?? null,
                gitopsSyncOnStartup: syncOnStartup,
                gitopsPrune: prune,
                gitopsWebhookSecret: webhookSecret,
            } as unknown as ParameterUpdate
            await api.updateParameters({ parameterUpdate })
            if (webhookSecret !== undefined) {
                webhookSecretSet = webhookSecret !== null
                webhookSecret = undefined
                webhookCleared = false
                webhookGenerated = false
            }
            // Reloads the redacted source, so a saved password shows as stored
            await load()
            await reloadServerInfo()
            // Not awaited: a fetch can take minutes
            check = source
                ? api.dryRunGitops({ syncGitopsRequest: {} })
                : undefined
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    function generateWebhookSecret(): void {
        webhookSecret = Array.from(
            crypto.getRandomValues(new Uint8Array(24)),
            byte => byte.toString(16).padStart(2, '0'),
        ).join('')
        webhookGenerated = true
    }

    async function exportUnmanaged(): Promise<void> {
        if (
            !confirm(
                'The export contains the credentials of every unmanaged target and SSH client key in plain text unless encryption at rest is on. Download it?',
            )
        ) {
            return
        }
        error = undefined
        try {
            downloadBlob(
                await api.exportGitopsUnmanaged(),
                'warpgate-unmanaged.yaml',
            )
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<div class="wg-page-narrow">
    <div class="wg-page-head">
        <h1>GitOps settings</h1>
        <a href="/status/gitops" use:link>Sync status &amp; history</a>
    </div>

    <PermissionGate
        perm="gitopsManage"
        message="You have no permission to manage GitOps."
    >
        {#if error}
            <Callout tone="danger">{error}</Callout>
        {/if}
        <Loadable promise={initPromise}>
            <form
                class="wg-field-stack"
                bind:this={formEl}
                oninput={refreshValidity}
                onchange={refreshValidity}
                onsubmit={e => e.preventDefault()}
            >
                <Select
                    label="Configuration source"
                    options={SOURCE_KINDS}
                    value={source?.kind ?? ''}
                    onchange={e =>
                        setKind((e.currentTarget as HTMLSelectElement).value)}
                />

                {#if source?.kind === 'Directory'}
                    {@const dir = source}
                    <Input
                        label="Path"
                        required
                        mono
                        hint="Must be mounted on every node"
                        bind:value={dir.path}
                    />
                {:else if source?.kind === 'Git'}
                    {@const git = source}
                    <Input
                        label="URL"
                        type="url"
                        required
                        mono
                        pattern={'(https|file)://[^@\\/]*(/.*)?'}
                        placeholder="https://git.example.com/infra.git"
                        bind:value={git.url}
                    />
                    <Input
                        label="Branch, tag or commit"
                        required
                        mono
                        bind:value={git.reference}
                    />
                    <Input
                        label="Path within the repository"
                        mono
                        pattern={'[^\\/\\\\.][^\\/\\\\]*(\\/[^\\/\\\\.][^\\/\\\\]*)*'}
                        placeholder="Repository root"
                        value={git.path ?? ''}
                        oninput={e => (git.path = inputValue(e) || undefined)}
                    />
                    <Input
                        label="Username"
                        autocomplete="off"
                        placeholder="Optional"
                        value={git.username ?? ''}
                        oninput={e =>
                            (git.username = inputValue(e) || undefined)}
                    />
                    <SecretRefInput
                        bind:value={git.password}
                        inlineLabel="Password or token"
                        hint={gitPasswordKept
                            ? 'A password or token is stored; leave empty to keep it'
                            : gitPasswordDropped
                              ? `The stored password or token belongs to ${storedUrl} and will be dropped; enter one for the new URL`
                              : undefined}
                    />
                {/if}

                {#if check}
                    <GitopsSourceCheck {check} />
                {/if}

                <div class="docs">
                    <a
                        href="https://warpgate.null.page/gitops/?utm_source=app&utm_content=gitops"
                        target="_blank"
                        rel="noreferrer"
                    >
                        <Fa icon={faBook} />
                        GitOps Documentation
                    </a>
                    {#if !source?.kind}
                        <a
                            href="/@warpgate/admin/api/playground#/operations/sync_gitops"
                            target="_blank"
                        >
                            <Fa icon={faBook} />
                            Config submission API
                        </a>
                    {/if}
                    <a
                        href="/@warpgate/admin#/config/gitops/schema"
                        target="_blank"
                    >
                        <Fa icon={faBook} />
                        Config file schema
                    </a>
                </div>

                <h2>Options</h2>
                <Toggle
                    label="Delete objects that are no longer present in the config"
                    bind:checked={prune}
                />

                {#if source}
                    <h2>Automatic sync</h2>
                    <Toggle
                        label="Sync once when Warpgate starts"
                        bind:checked={syncOnStartup}
                    />
                    <DurationInput
                        label="Sync every"
                        seconds={intervalSeconds}
                        onChange={v => {
                            intervalSeconds = v
                        }}
                    />
                    <p class="wg-page-lede">
                        For added safety, if more than half of the managed
                        objects are deleted in the config, a manual sync will be
                        required.
                    </p>

                    <h2>Webhook</h2>
                    <CopyableTextArea label="Webhook URL" value={webhookUrl} />
                    <Input
                        label="Webhook secret"
                        type={webhookGenerated ? 'text' : 'password'}
                        autocomplete="off"
                        mono
                        placeholder={webhookSecretSet && !webhookCleared
                            ? '********'
                            : undefined}
                        error={webhookTooShort
                            ? 'Use at least 16 characters'
                            : undefined}
                        hint={webhookGenerated
                            ? 'Copy the secret before saving'
                            : undefined}
                        value={webhookSecret ?? ''}
                        oninput={e => {
                            webhookGenerated = false
                            webhookSecret =
                                inputValue(e) ||
                                (webhookCleared ? null : undefined)
                        }}
                    />
                    <div class="secret-actions">
                        <Button size="compact" onclick={generateWebhookSecret}>
                            Generate
                        </Button>
                        {#if webhookSecretSet && !webhookCleared}
                            <Button
                                size="compact"
                                variant="ghost"
                                onclick={() => {
                                    webhookSecret = null
                                    webhookCleared = true
                                }}
                            >
                                Clear
                            </Button>
                        {/if}
                    </div>
                    <p class="wg-page-lede">
                        Supports GitHub, Gitea, Forgejo, GitLab and Bitbucket.
                        For Azure DevOps, use Basic authentication with any
                        username and this secret as the password.
                    </p>
                {/if}

                <StickyActionBar>
                    {#snippet start()}
                        <Button click={exportUnmanaged}>
                            Export unmanaged
                        </Button>
                    {/snippet}
                    <Button
                        variant="primary"
                        disabled={!formValid || webhookTooShort}
                        click={save}
                    >
                        Save
                    </Button>
                </StickyActionBar>
            </form>
        </Loadable>
    </PermissionGate>
</div>

<style>
    .docs {
        display: flex;
        flex-direction: column;
        gap: 0.5rem;
    }

    .docs a {
        display: inline-flex;
        align-items: center;
        align-self: flex-start;
        gap: var(--wg-space-sm);
    }

    .secret-actions {
        display: flex;
        gap: 0.5rem;
    }
</style>
