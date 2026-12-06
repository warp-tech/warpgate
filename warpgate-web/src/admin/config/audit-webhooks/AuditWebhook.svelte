<script lang="ts">
    import { Alert, FormGroup, Input, Label } from '@sveltestrap/sveltestrap'
    import {
        type AuditWebhook,
        api,
        type UpdateAuditWebhookRequest,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import { replace } from 'svelte-spa-router'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()
    let destination: AuditWebhook | undefined = $state()
    let enabled = $state(true)
    let events = $state('')
    let url = $state('')
    let secret = $state('')
    let secretAction = $state<'keep' | 'replace' | 'remove'>('keep')
    let saving = $state(false)
    let error: string | undefined = $state()
    let form: HTMLFormElement | undefined = $state()
    let initPromise: Promise<void> | undefined = $state()

    setCurrentSidebarSubtitle(() => destination?.id)
    $effect(() => {
        initPromise = $adminPermissions.configEdit ? init(params.id) : undefined
    })

    function applyResponse(response: AuditWebhook) {
        destination = response
        enabled = response.enabled
        events = response.events.join('\n')
        url = response.url
        secret = ''
        secretAction = 'keep'
    }

    async function init(id: string) {
        destination = undefined
        error = undefined
        const response = await api.getAuditWebhook({ id })
        if (params.id === id) applyResponse(response)
    }

    async function update() {
        if (!$adminPermissions.configEdit || !destination || saving) return
        error = undefined
        if (!form?.reportValidity()) return
        if (secretAction === 'replace' && !secret) {
            error = 'Enter a new secret or choose Remove.'
            return
        }
        const request: UpdateAuditWebhookRequest = {
            url: url.trim(),
            enabled,
            events: events
                .split(/\r?\n/)
                .map(event => event.trim())
                .filter(Boolean),
        }
        // Omit the secret to keep it; an empty secret removes it.
        if (secretAction === 'replace') request.secret = secret
        if (secretAction === 'remove') request.secret = ''
        const id = destination.id
        saving = true
        try {
            const response = await api.updateAuditWebhook({
                id,
                updateAuditWebhookRequest: request,
            })
            if (params.id === id) applyResponse(response)
        } catch (e) {
            error = await stringifyError(e)
            throw e
        } finally {
            saving = false
        }
    }

    async function remove() {
        if (!$adminPermissions.configEdit || !destination || saving) return
        const id = destination.id
        if (!confirm(`Delete audit webhook destination "${id}"?`)) return
        error = undefined
        saving = true
        try {
            await api.deleteAuditWebhook({ id })
            replace('/manage/audit-webhooks')
        } catch (e) {
            error = await stringifyError(e)
            throw e
        } finally {
            saving = false
        }
    }
</script>

{#if !$adminPermissions.configEdit}
    <Alert color="warning">Configuration edit permission is required.</Alert>
{:else if initPromise}
    <Loadable promise={initPromise}>
        {#if destination}
            <div class="container-max-md">
                <div class="page-summary-bar">
                    <div>
                        <h1>audit webhook</h1>
                        <div class="text-muted text-break">
                            {destination.id}
                        </div>
                    </div>
                </div>
                {#if error}
                    <Alert color="danger">{error}</Alert>
                {/if}
                <p>
                    Secret:
                    {destination.hasSecret ? 'Configured' : 'Not configured'}.
                    Saved secrets cannot be retrieved.
                </p>
                <form
                    bind:this={form}
                    onsubmit={e => {
                        e.preventDefault()
                        void update().catch(() => {})
                    }}
                >
                    <fieldset
                        disabled={saving || !$adminPermissions.configEdit}
                    >
                        <FormGroup check>
                            <Label check
                                ><Input
                                    type="checkbox"
                                    bind:checked={enabled}
                                />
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
                                >One exact, case-sensitive _type per line, for
                                example UserAuthenticated1 or
                                TargetSessionStarted1. Leave empty for all
                                events.</small
                            >
                        </FormGroup>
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
                                >HTTP(S) URL without userinfo or a
                                fragment.</small
                            >
                        </FormGroup>
                        <FormGroup>
                            <Label for="webhook-secret-action"
                                >Signing key</Label
                            >
                            <select
                                id="webhook-secret-action"
                                class="form-select"
                                bind:value={secretAction}
                                onchange={() => {
                                    secret = ''
                                }}
                            >
                                <option value="keep">
                                    Keep the current secret
                                </option>
                                <option value="replace">
                                    Replace with a new secret
                                </option>
                                <option value="remove">
                                    Remove secret / use no signature
                                </option>
                            </select>
                        </FormGroup>
                        {#if secretAction === 'replace'}
                            <FormGroup>
                                <Label for="webhook-secret">New secret</Label>
                                <Input
                                    id="webhook-secret"
                                    type="password"
                                    bind:value={secret}
                                    autocomplete="new-password"
                                    required
                                />
                                <small class="form-text text-muted"
                                    >Write-only HMAC signing key.</small
                                >
                            </FormGroup>
                        {/if}
                    </fieldset>
                </form>
                <StickyActionBar>
                    <AsyncButton
                        click={update}
                        color="primary"
                        disabled={saving || !$adminPermissions.configEdit}
                        >Update</AsyncButton
                    >
                    <AsyncButton
                        click={remove}
                        type="button"
                        color="danger"
                        disabled={saving || !$adminPermissions.configEdit}
                        >Remove destination</AsyncButton
                    >
                </StickyActionBar>
            </div>
        {/if}
    </Loadable>
{/if}
