<script lang="ts">
    import {
        faComputer,
        faEllipsisVertical,
        faTerminal,
        faTicket,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Button,
        ButtonGroup,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
        FormGroup,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import {
        ApprovalScope,
        api,
        type CommandApprovalItem,
        type SessionApprovalItem,
        type TicketRequest,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import {
        loadPendingRequests,
        watchPendingRequests,
    } from 'common/approvalRequests'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import { formatDurationAsHumantime } from 'common/duration'
    import EmptyState from 'common/EmptyState.svelte'
    import { errorStatus, stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import Fa from 'svelte-fa'

    // One inbox entry, whichever kind of request produced it. `at` is the
    // shared sort key so both kinds interleave chronologically, and `key`
    // identifies the entry in the list: a session holds a question per gated
    // target it reaches, so its id alone does not distinguish them.
    type Entry = { key: string; at: Date } & (
        | { kind: 'session'; session: SessionApprovalItem }
        | { kind: 'command'; command: CommandApprovalItem }
        | { kind: 'ticket'; ticket: TicketRequest }
    )

    let sessions: SessionApprovalItem[] = $state([])
    let commands: CommandApprovalItem[] = $state([])
    let tickets: TicketRequest[] = $state([])
    // Separate slots: a background refresh must not eat the message telling
    // the admin their action failed, and an action must not hide a list that
    // has stopped loading.
    let loadError: string | undefined = $state()
    let actionError: string | undefined = $state()
    let error = $derived(actionError ?? loadError)
    // Gates the first render only; the watch drives every refresh after it.
    let loaded = $state(false)
    let denyModalRequest: TicketRequest | undefined = $state()
    let denyReason = $state('')
    let denyError: string | undefined = $state()

    let canSeeSessions = $derived($adminPermissions.approveSessions)
    let canManageTickets = $derived($adminPermissions.ticketRequestsManage)

    // Oldest first: the longest-waiting request is the one to action next.
    let entries: Entry[] = $derived(
        [
            ...sessions.map(
                (session): Entry => ({
                    kind: 'session',
                    key: `session:${session.id}:${session.target}`,
                    at: session.started,
                    session,
                }),
            ),
            ...commands.map(
                (command): Entry => ({
                    kind: 'command',
                    key: `command:${command.id}`,
                    at: command.started,
                    command,
                }),
            ),
            ...tickets.map(
                (ticket): Entry => ({
                    kind: 'ticket',
                    key: `ticket:${ticket.id}`,
                    at: ticket.created,
                    ticket,
                }),
            ),
        ].sort((a, b) => a.at.getTime() - b.at.getTime()),
    )

    // Swallows the error so a failed background refresh leaves the last known
    // list on screen instead of blanking the inbox.
    async function refresh() {
        try {
            const result = await loadPendingRequests({
                canSeeSessions,
                canManageTickets,
            })
            sessions = result.sessions
            commands = result.commands
            tickets = result.tickets
            loadError = undefined
        } catch (err) {
            loadError = await stringifyError(err)
        }
        loaded = true
    }

    // Returned from the effect, not registered with onDestroy: re-running the
    // effect must tear down the previous watch, which onDestroy (scoped to the
    // component) would defer until unmount, leaking a socket per run.
    $effect(() =>
        watchPendingRequests({ canSeeSessions, canManageTickets }, () => {
            void refresh()
        }),
    )

    // A 404 means someone else already resolved it, or the held session gave
    // up waiting — the entry is simply gone. It answers with no body, so it
    // needs saying here; a shared queue produces it routinely and "API error:"
    // with nothing after it explains nothing.
    async function describeFailure(err: unknown): Promise<string> {
        return errorStatus(err) === 404
            ? 'This request is no longer waiting — someone else answered it, or the session gave up.'
            : await stringifyError(err)
    }

    // Rethrows so the button that ran it marks the failure, and reloads either
    // way: a failed action usually means the entry has moved on without us.
    async function runAction(action: () => Promise<unknown>): Promise<void> {
        actionError = undefined
        try {
            await action()
        } catch (err) {
            actionError = await describeFailure(err)
            throw err
        } finally {
            await refresh()
        }
    }

    // The target is echoed with the decision so it lands on the question this
    // list rendered — a request reopened for another target since then reads
    // as already gone (404) rather than getting an answer meant for this one.
    async function approveSession(
        item: SessionApprovalItem,
        scope: ApprovalScope,
    ) {
        await runAction(() =>
            api.approveSession({
                id: item.id,
                approveSessionRequest: { scope, target: item.target },
            }),
        )
    }

    async function rejectSession(item: SessionApprovalItem) {
        await runAction(() =>
            api.rejectSession({
                id: item.id,
                rejectSessionRequest: { target: item.target },
            }),
        )
    }

    // The command is echoed with the decision so it lands on the exact
    // command this list rendered — a different stored command reads as
    // already gone (404) rather than getting an approval meant for this one.
    async function approveCommand(item: CommandApprovalItem) {
        await runAction(() =>
            api.approveCommand({
                id: item.id,
                resolveCommandRequest: { command: item.command },
            }),
        )
    }

    async function rejectCommand(item: CommandApprovalItem) {
        await runAction(() =>
            api.rejectCommand({
                id: item.id,
                resolveCommandRequest: { command: item.command },
            }),
        )
    }

    async function approveTicket(request: TicketRequest) {
        await runAction(() => api.approveTicketRequest({ id: request.id }))
    }

    // Reports into the modal it is run from, not the page behind it.
    async function denyTicket() {
        if (!denyModalRequest) {
            return
        }
        denyError = undefined
        try {
            await api.denyTicketRequest({
                id: denyModalRequest.id,
                denyTicketRequestBody: { reason: denyReason || undefined },
            })
        } catch (err) {
            denyError = await describeFailure(err)
            throw err
        }
        denyModalRequest = undefined
        denyReason = ''
        await refresh()
    }
</script>

<div class="page-summary-bar">
    <h1>requests</h1>
</div>

<OnboardingHint>
    When your user requests a ticket, a just-in-time session approval or a
    command approval, the request will appear here.
</OnboardingHint>

{#if !canSeeSessions && !canManageTickets}
    <Alert color="warning">You have no permission to view requests.</Alert>
{:else}
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    {#if !loaded}
        <DelayedSpinner />
    {:else}
        {#if !entries.length}
            <EmptyState title="Nothing right now" />
        {/if}

        <div class="list-group list-group-flush">
            {#each entries as entry (entry.key)}
                <div
                    class="list-group-item d-flex flex-wrap align-items-center gap-4"
                >
                    {#if entry.kind === 'session'}
                        <Fa icon={faComputer} fw />
                        <div>
                            <div>
                                <strong>{entry.session.username}</strong>
                                <span class="text-muted">
                                    is connecting to
                                </span>
                                <strong>{entry.session.target}</strong>
                            </div>
                            <div class="small text-muted">
                                {#if entry.session.address}
                                    {entry.session.address}
                                    ·
                                {/if}
                                <RelativeDate date={entry.session.started} />
                            </div>
                        </div>

                        <div class="ms-auto d-flex align-items-center">
                            <ButtonGroup>
                                {#if entry.session.cachingGraceSeconds}
                                    <AsyncButton
                                        color="success"
                                        click={() =>
                                            approveSession(
                                                entry.session,
                                                ApprovalScope.Target,
                                            )}
                                    >
                                        Approve for
                                        {formatDurationAsHumantime(
                                            entry.session.cachingGraceSeconds,
                                        )}
                                    </AsyncButton>
                                    <Dropdown class="btn-group">
                                        <DropdownToggle
                                            color="success"
                                            class="px-3"
                                        >
                                            <Fa icon={faEllipsisVertical} />
                                        </DropdownToggle>

                                        <DropdownMenu end>
                                            <DropdownItem
                                                onclick={() =>
                                                    approveSession(
                                                        entry.session,
                                                        ApprovalScope.AllTargets,
                                                    )}
                                            >
                                                Approve for all targets for
                                                {formatDurationAsHumantime(
                                                    entry.session
                                                        .cachingGraceSeconds,
                                                )}
                                            </DropdownItem>
                                            <DropdownItem
                                                onclick={() =>
                                                    approveSession(
                                                        entry.session,
                                                        ApprovalScope.Once,
                                                    )}
                                            >
                                                Approve this time only
                                            </DropdownItem>
                                        </DropdownMenu>
                                    </Dropdown>
                                {:else}
                                    <AsyncButton
                                        color="success"
                                        click={() =>
                                            approveSession(
                                                entry.session,
                                                ApprovalScope.Once,
                                            )}
                                    >
                                        Approve
                                    </AsyncButton>
                                {/if}
                                <AsyncButton
                                    color="danger"
                                    click={() => rejectSession(entry.session)}
                                >
                                    Reject
                                </AsyncButton>
                            </ButtonGroup>
                        </div>
                    {:else if entry.kind === 'command'}
                        <Fa icon={faTerminal} fw />
                        <div class="command-approval-body">
                            <div>
                                <strong>{entry.command.username}</strong>
                                <span class="text-muted">
                                    wants to run a command on
                                </span>
                                <strong>{entry.command.target}</strong>
                            </div>
                            <pre class="command-approval-command">{entry
                                    .command.command}</pre>
                            {#if entry.command.environment.length}
                                <div class="small text-muted">
                                    Environment:
                                    {#each entry.command
                                        .environment as env (env.name)}
                                        <code>{env.name}={env.value}</code>
                                    {/each}
                                </div>
                            {/if}
                            <div class="small text-muted">
                                {#if entry.command.address}
                                    {entry.command.address}
                                    ·
                                {/if}
                                <RelativeDate date={entry.command.started} />
                            </div>
                        </div>

                        <ButtonGroup class="command-approval-actions">
                            <AsyncButton
                                color="success"
                                click={() => approveCommand(entry.command)}
                            >
                                Approve command
                            </AsyncButton>
                            <AsyncButton
                                color="danger"
                                click={() => rejectCommand(entry.command)}
                            >
                                Reject
                            </AsyncButton>
                        </ButtonGroup>
                    {:else}
                        <Fa icon={faTicket} fw />
                        <div>
                            <div>
                                <strong>
                                    {entry.ticket.username ??
                                        entry.ticket.userId}
                                </strong>
                                <span class="text-muted">
                                    needs a ticket for
                                </span>
                                <strong>
                                    {entry.ticket.targetName ??
                                        entry.ticket.targetId}
                                </strong>
                            </div>
                            <div class="small text-muted">
                                {#if entry.ticket.requestedDurationSeconds}
                                    valid for
                                    {formatDurationAsHumantime(
                                        entry.ticket.requestedDurationSeconds,
                                    )}
                                    ·
                                {/if}
                                <RelativeDate date={entry.ticket.created} />
                                {#if entry.ticket.description}
                                    <div>{entry.ticket.description}</div>
                                {/if}
                            </div>
                        </div>

                        <ButtonGroup class="ms-auto">
                            <AsyncButton
                                color="success"
                                click={() => approveTicket(entry.ticket)}
                            >
                                Approve
                            </AsyncButton>
                            <Button
                                color="danger"
                                onclick={() => {
                                    denyModalRequest = entry.ticket
                                    denyReason = ''
                                    denyError = undefined
                                }}
                            >
                                Reject
                            </Button>
                        </ButtonGroup>
                    {/if}
                </div>
            {/each}
        </div>
    {/if}
{/if}

<Modal
    isOpen={!!denyModalRequest}
    toggle={() => (denyModalRequest = undefined)}
>
    <ModalBody>
        {#if denyError}
            <Alert color="danger">{denyError}</Alert>
        {/if}
        {#if denyModalRequest}
            <p>
                Deny request from
                <strong>
                    {denyModalRequest.username ?? denyModalRequest.userId}
                </strong>
                to
                <strong>
                    {denyModalRequest.targetName ?? denyModalRequest.targetId}
                </strong
                >?
            </p>
            <FormGroup floating label="Reason (optional)">
                <input
                    type="text"
                    bind:value={denyReason}
                    class="form-control"
                    placeholder="Why is this being denied?"
                    maxlength="2000"
                >
            </FormGroup>
        {/if}
    </ModalBody>
    <ModalFooter>
        <AsyncButton class="modal-button" color="danger" click={denyTicket}>
            Deny
        </AsyncButton>
        <Button
            class="modal-button"
            color="secondary"
            onclick={() => (denyModalRequest = undefined)}
        >
            Cancel
        </Button>
    </ModalFooter>
</Modal>

<style>
    /* The command is the decision, so it gets the full row width on
       narrow screens and the buttons wrap below it instead of
       squeezing it into a column. */
    .command-approval-body {
        flex: 1 1 20rem;
        min-width: 0;
    }

    :global(.command-approval-actions) {
        flex: 1 1 100%;
    }

    :global(.command-approval-actions .btn) {
        flex: 1;
        padding-top: 0.75rem;
        padding-bottom: 0.75rem;
    }

    .command-approval-command {
        margin: 0.5rem 0;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--bs-border-color);
        border-radius: 0.375rem;
        color: inherit;
        font-size: 0.875rem;
        white-space: pre-wrap;
        word-break: break-all;
    }
</style>
