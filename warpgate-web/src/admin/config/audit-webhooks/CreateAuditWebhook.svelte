<script lang="ts">
    import { Alert, FormGroup, Input, Label } from '@sveltestrap/sveltestrap'
    import { api } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { link, replace } from 'svelte-spa-router'

    let url = $state('')
    let secret = $state('')
    let enabled = $state(true)
    let events = $state('')
    let saving = $state(false)
    let error: string | undefined = $state()

    async function save() {
        if (!$adminPermissions.configEdit || saving) return
        error = undefined
        if (!url.trim()) {
            error = 'URL is required'
            return
        }
        saving = true
        try {
            await api.createAuditWebhook({
                createAuditWebhookRequest: {
                    url: url.trim(),
                    secret: secret || undefined,
                    enabled,
                    events: events
                        .split(/\r?\n/)
                        .map(event => event.trim())
                        .filter(Boolean),
                },
            })
            url = ''
            secret = ''
            replace('/manage/audit-webhooks')
        } catch (e) {
            error = await stringifyError(e)
            throw e
        } finally {
            saving = false
        }
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar"><h1>add an audit webhook</h1></div>
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}
    {#if !$adminPermissions.configEdit}
        <Alert color="warning"
            >Configuration edit permission is required.</Alert
        >
    {/if}
    <form
        onsubmit={e => {
            e.preventDefault()
            void save().catch(() => {})
        }}
    >
        <fieldset disabled={!$adminPermissions.configEdit || saving}>
            <FormGroup>
                <Label for="webhook-url">Destination URL</Label>
                <Input
                    id="webhook-url"
                    type="url"
                    bind:value={url}
                    required
                    autocomplete="off"
                />
                <small class="form-text text-muted"
                    >HTTP(S) URL without userinfo or a fragment.</small
                >
            </FormGroup>
            <FormGroup>
                <Label for="webhook-secret">Secret</Label>
                <Input
                    id="webhook-secret"
                    type="password"
                    bind:value={secret}
                    autocomplete="new-password"
                />
                <small class="form-text text-muted"
                    >Optional HMAC signing key. Write-only; leave empty for no
                    signature.</small
                >
            </FormGroup>
            <FormGroup check>
                <Label check
                    ><Input type="checkbox" bind:checked={enabled} />
                    Enabled</Label
                >
            </FormGroup>
            <FormGroup>
                <Label for="webhook-events">Events</Label>
                <Input
                    id="webhook-events"
                    type="textarea"
                    bind:value={events}
                />
                <small class="form-text text-muted"
                    >One exact, case-sensitive _type per line, for example
                    UserAuthenticated1 or TargetSessionStarted1. Leave empty for
                    all events.</small
                >
            </FormGroup>
        </fieldset>
        <div class="d-flex gap-2 mt-5">
            <AsyncButton
                click={save}
                color="primary"
                disabled={!$adminPermissions.configEdit || saving}
                >Create</AsyncButton
            >
            <a class="btn btn-secondary" href="/manage/audit-webhooks" use:link
                >Cancel</a
            >
        </div>
    </form>
</div>
