<script lang="ts" module>
    import type { ActivatedTicketTargetInfo } from 'gateway/lib/api'

    export interface TicketRequestResult {
        // Set when the request was auto-approved and a ticket was issued.
        secret?: string
        target?: ActivatedTicketTargetInfo
    }
</script>

<script lang="ts">
    import {
        Alert,
        Button,
        FormGroup,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import AsyncButton from 'common/AsyncButton.svelte'
    import {
        formatDurationAsHumantime,
        parseHumantimeDuration,
    } from 'common/duration'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import { api, type TicketRequestTarget } from 'gateway/lib/api'
    import { serverInfo } from 'gateway/lib/store'

    // Matches the server-side limit in warpgate-core/src/ticket_requests.rs
    const DESCRIPTION_MAX_LENGTH = 2000
    const DEFAULT_DURATION_SECONDS = 8 * 3600

    interface Props {
        isOpen: boolean
        targets: TicketRequestTarget[] | undefined
        // Preselected target; the other two are only honoured alongside it.
        target?: string
        description?: string
        duration?: string
        onCreated: (result: TicketRequestResult) => void | Promise<void>
    }

    let {
        isOpen = $bindable(),
        targets,
        target = undefined,
        description: initialDescription = undefined,
        duration: initialDuration = undefined,
        onCreated,
    }: Props = $props()

    let error: string | undefined = $state()
    let selectedTarget = $state('')
    let description = $state('')
    let descriptionTouched = $state(false)
    let durationText = $state('')
    let durationTouched = $state(false)

    // Every time the modal opens it starts from what the caller asked for.
    $effect(() => {
        if (!isOpen) {
            return
        }
        error = undefined
        selectedTarget = target ?? ''
        description = target
            ? [...(initialDescription ?? '')]
                  .slice(0, DESCRIPTION_MAX_LENGTH)
                  .join('')
            : ''
        descriptionTouched = false
        durationTouched = !!(target && initialDuration)
        durationText = (target && initialDuration) || ''
    })

    $effect(() => {
        if (isOpen && targets?.[0] && !selectedTarget) {
            selectedTarget = targets[0].name
        }
    })

    let selectedTicketRequestTarget = $derived(
        targets?.find(t => t.name === selectedTarget),
    )
    let maxDurationSeconds = $derived(
        selectedTicketRequestTarget?.ticketMaxDurationSeconds ??
            $serverInfo?.ticketMaxDurationSeconds,
    )

    $effect(() => {
        if (!isOpen || durationTouched) {
            return
        }
        durationText = formatDurationAsHumantime(
            Math.min(
                DEFAULT_DURATION_SECONDS,
                maxDurationSeconds || DEFAULT_DURATION_SECONDS,
            ),
        )
    })

    let unavailableTarget = $derived.by(() => {
        if (!selectedTarget || !targets) {
            return undefined
        }
        return targets.some(t => t.name === selectedTarget)
            ? undefined
            : selectedTarget
    })

    let durationSeconds = $derived(parseHumantimeDuration(durationText))

    let durationError = $derived.by(() => {
        if (durationText.trim() && !durationSeconds) {
            return 'Invalid duration. Examples: 30m, 8h, 1d, 2h30m'
        }
        if (!durationSeconds || !maxDurationSeconds) {
            return undefined
        }
        if (durationSeconds > maxDurationSeconds) {
            return `Maximum duration: ${formatDurationAsHumantime(maxDurationSeconds)}`
        }
        return undefined
    })

    let descriptionRequired = $derived(
        $serverInfo?.ticketRequireDescription ?? false,
    )
    let descriptionMissing = $derived(
        descriptionRequired && !description.trim(),
    )

    let formInvalid = $derived(
        !!durationError || descriptionMissing || !!unavailableTarget,
    )

    async function createRequest() {
        if (formInvalid) {
            return
        }
        error = undefined
        try {
            const result = await api.createTicketRequest({
                createTicketRequestBody: {
                    targetName: selectedTarget,
                    durationSeconds: durationSeconds || undefined,
                    description: description || undefined,
                },
            })
            isOpen = false
            await onCreated({
                secret: result.autoApprovedTicketSecret,
                target: result.target,
            })
        } catch (err) {
            error = await stringifyError(err)
            throw err
        }
    }
</script>

<Modal {isOpen} toggle={() => (isOpen = false)}>
    <ModalBody>
        <h4 class="mb-3">Request a ticket</h4>

        {#if error}
            <Alert color="danger" fade={false}>{error}</Alert>
        {/if}

        {#if targets?.length}
            {#if unavailableTarget}
                <Alert color="warning" fade={false}>
                    <strong>{unavailableTarget}</strong>
                    is not available for ticket requests. Select a target below.
                </Alert>
            {/if}

            <form onsubmit={e => e.preventDefault()}>
                <FormGroup floating label="Target">
                    <select
                        bind:value={selectedTarget}
                        class="form-control"
                        required
                    >
                        {#each targets as t (t.name)}
                            <option value={t.name}>
                                {t.name}
                            </option>
                        {/each}
                    </select>
                </FormGroup>

                <FormGroup
                    floating
                    label={descriptionRequired
                        ? 'Description (required)'
                        : 'Description'}
                >
                    <input
                        type="text"
                        bind:value={description}
                        class="form-control"
                        class:is-invalid={descriptionMissing &&
                            descriptionTouched}
                        placeholder="Why do you need access?"
                        maxlength={DESCRIPTION_MAX_LENGTH}
                        onblur={() => (descriptionTouched = true)}
                    >
                    {#if descriptionMissing}
                        <small class="form-text text-muted">
                            A description is required for ticket requests.
                        </small>
                    {/if}
                </FormGroup>

                <FormGroup floating label="Duration">
                    <input
                        type="text"
                        bind:value={durationText}
                        class="form-control"
                        class:is-invalid={!!durationError}
                        placeholder="e.g. 8h, 30m, 1d"
                        oninput={() => (durationTouched = true)}
                    >
                    {#if durationError}
                        <div class="invalid-feedback">{durationError}</div>
                    {:else if maxDurationSeconds}
                        <small class="form-text text-muted">
                            Maximum:
                            {formatDurationAsHumantime(maxDurationSeconds)}
                        </small>
                    {:else}
                        <small class="form-text text-muted">
                            Examples: 30m, 8h, 1d, 2h30m
                        </small>
                    {/if}
                </FormGroup>
            </form>
        {:else if targets}
            <EmptyState
                title="No targets available"
                hint={unavailableTarget
                    ? `${unavailableTarget} is not available for ticket requests.`
                    : ''}
            />
        {/if}
    </ModalBody>
    <ModalFooter>
        <AsyncButton
            color="primary"
            class="modal-button"
            click={createRequest}
            disabled={formInvalid || !targets?.length}
        >
            Request ticket
        </AsyncButton>

        <Button
            class="modal-button"
            color="secondary"
            onclick={() => (isOpen = false)}
        >
            Close
        </Button>
    </ModalFooter>
</Modal>
