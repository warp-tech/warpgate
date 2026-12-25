<script lang="ts">
    import { faTicket } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Button } from '@sveltestrap/sveltestrap'
    import AsyncButton from 'common/AsyncButton.svelte'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import { routeQueryParams } from 'common/helpers'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { statusColor, statusIcon } from 'common/ticketRequestStatus'
    import {
        type ActivatedTicketTargetInfo,
        api,
        type MyTicketModel,
        type TicketRequestModel,
        TicketRequestStatus,
        type TicketRequestTarget,
    } from 'gateway/lib/api'
    import { onMount } from 'svelte'
    import Fa from 'svelte-fa'
    import TicketRequestModal, {
        type TicketRequestResult,
    } from './TicketRequestModal.svelte'
    import TicketSecret from './TicketSecret.svelte'

    // Prefill from #/ticket-requests?target=x&description=y&duration=8h
    // `target` is what makes such a link meaningful; the other params are only
    // honoured alongside it, so a link can't open a plausible-looking prefilled
    // request against whichever target happens to be first in the dropdown.
    const urlParams = routeQueryParams()
    const paramTarget = urlParams.get('target') ?? undefined
    const paramDescription = urlParams.get('description') ?? undefined
    const paramDuration = urlParams.get('duration') ?? undefined

    let error: string | undefined = $state()
    let success: string | undefined = $state()
    let lastSecret: string | undefined = $state()
    let lastTarget: ActivatedTicketTargetInfo | undefined = $state()
    let requests: TicketRequestModel[] | undefined = $state()
    let tickets: MyTicketModel[] | undefined = $state()
    let ticketRequestTargets: TicketRequestTarget[] | undefined = $state()
    let showForm = $state(!!paramTarget)
    let formTarget = $state(paramTarget)
    let showAllRequests = $state(false)
    let now = $state(Date.now())

    onMount(() => {
        const interval = setInterval(() => {
            now = Date.now()
        }, 1000)
        return () => clearInterval(interval)
    })

    const REQUEST_PAGE_SIZE = 25
    let visibleRequests = $derived.by(() => {
        if (!requests) {
            return []
        }
        if (showAllRequests) {
            return requests
        }
        return requests.slice(0, REQUEST_PAGE_SIZE)
    })

    async function load() {
        const [r, t, trt] = await Promise.all([
            api.getMyTicketRequests(),
            api.getMyTickets(),
            api.getTicketRequestTargets(),
        ])
        requests = r
        tickets = t
        ticketRequestTargets = trt
    }

    const initPromise = load()

    async function onRequestCreated(result: TicketRequestResult) {
        if (result.secret && result.target) {
            success = 'Ticket was auto-approved'
            lastSecret = result.secret
            lastTarget = result.target
        } else {
            success = 'Request submitted and is pending admin approval'
        }
        await load()
    }

    function openRequestForm() {
        // A prefilled link applies to the form it opened on page load only.
        formTarget = undefined
        showForm = true
        error = undefined
        success = undefined
        lastSecret = undefined
        lastTarget = undefined
    }

    async function activateRequest(request: TicketRequestModel) {
        error = undefined
        success = undefined
        lastSecret = undefined
        lastTarget = undefined
        try {
            const result = await api.activateTicketRequest({ id: request.id })
            if (result.secret) {
                success = 'Ticket activated'
                lastSecret = result.secret
                lastTarget = result.target
            }
            showForm = false
            await load()
        } catch (err) {
            error = await stringifyError(err)
            throw err
        }
    }

    async function deleteTicket(ticket: MyTicketModel) {
        try {
            await api.deleteMyTicket({ id: ticket.id })
            await load()
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<div class="page-summary-bar">
    <h1>Ticket requests</h1>
    <button
        type="button"
        class="btn btn-primary ms-auto"
        onclick={openRequestForm}
    >
        Request a ticket
    </button>
</div>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

{#if success}
    <Alert color="success" fade={false}>
        {success}
    </Alert>
    {#if lastSecret && lastTarget}
        <div class="my-5">
            <TicketSecret secret={lastSecret} target={lastTarget} />
        </div>
    {/if}
{/if}

<Loadable promise={initPromise}>
    <TicketRequestModal
        bind:isOpen={showForm}
        targets={ticketRequestTargets}
        target={formTarget}
        description={paramDescription}
        duration={paramDuration}
        onCreated={onRequestCreated}
    />

    {#if requests}
        <h4 class="mt-4">My requests</h4>
        {#if requests.length}
            <div class="list-group list-group-flush mb-4">
                {#each visibleRequests as request (request.id)}
                    <div class="list-group-item gap-3">
                        <span
                            class={statusColor(request.status)}
                            title={request.status}
                        >
                            <Fa icon={statusIcon(request.status)} fw />
                        </span>
                        <div class="me-auto">
                            <strong>{request.targetName}</strong>
                            <small class="d-block text-muted">
                                {request.status}
                                {#if request.denyReason}
                                    &mdash; {request.denyReason}
                                {/if}
                            </small>
                            {#if request.description}
                                <small class="d-block text-muted"
                                    >{request.description}</small
                                >
                            {/if}
                        </div>
                        {#if request.status === TicketRequestStatus.Approved &&
                            !request.ticketId}
                            <AsyncButton
                                color="success"
                                click={() => activateRequest(request)}
                            >
                                Activate
                            </AsyncButton>
                        {/if}
                        <small class="text-muted flex-shrink-0">
                            <RelativeDate date={request.created} />
                        </small>
                    </div>
                {/each}
            </div>
            {#if !showAllRequests && requests.length > REQUEST_PAGE_SIZE}
                <Button color="link" onclick={() => (showAllRequests = true)}>
                    Show all {requests.length} requests
                </Button>
            {/if}
        {:else}
            <EmptyState title="No ticket requests yet" />
        {/if}
    {/if}

    {#if tickets}
        <h4 class="mt-4">Active tickets</h4>
        {#if tickets.length}
            <div class="list-group list-group-flush">
                {#each tickets as ticket (ticket.id)}
                    {@const expired =
                        ticket.expiry != null && ticket.expiry.getTime() <= now}
                    <div class="list-group-item gap-3">
                        <Fa icon={faTicket} fw class="text-success" />
                        <div class="me-auto">
                            <strong>{ticket.targetName}</strong>
                            {#if ticket.description}
                                <small class="d-block text-muted"
                                    >{ticket.description}</small
                                >
                            {/if}
                            {#if ticket.expiry}
                                <small class="d-block text-muted">
                                    {expired ? 'Expired' : 'Expires'}
                                    {#key expired}
                                        <RelativeDate date={ticket.expiry} />
                                    {/key}
                                </small>
                            {/if}
                            {#if ticket.usesLeft != null}
                                <small class="d-block text-muted">
                                    {ticket.usesLeft}
                                    uses left
                                </small>
                            {/if}
                        </div>
                        <small class="text-muted flex-shrink-0">
                            <RelativeDate date={ticket.created} />
                        </small>
                        <Button
                            color="link"
                            size="sm"
                            onclick={() => deleteTicket(ticket)}
                        >
                            {expired ? 'Dismiss' : 'Revoke'}
                        </Button>
                    </div>
                {/each}
            </div>
        {:else}
            <EmptyState title="No active self-service tickets" />
        {/if}
    {/if}
</Loadable>

<style lang="scss">
    .list-group-item {
        display: flex;
        align-items: center;
    }
</style>
