<script lang="ts">
    import 'core-js/actual/map/group-by'

    import { faClipboard } from '@fortawesome/free-regular-svg-icons'
    import {
        faArrowRight,
        faClock,
        faDesktop,
        faEllipsisV,
        faTerminal,
        faTicket,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Button,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
        Tooltip,
    } from '@sveltestrap/sveltestrap'
    import CollapsibleGroupHeader from 'common/CollapsibleGroupHeader.svelte'
    import ConnectionInstructions from 'common/ConnectionInstructions.svelte'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import GettingStarted from 'common/GettingStarted.svelte'
    import { orderForGroupedList, resolveGroup } from 'common/groups'
    import InfoBox from 'common/InfoBox.svelte'
    import ItemList, {
        type Column,
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import ListOverflowMenu from 'common/ListOverflowMenu.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { TARGET_KIND_LABELS } from 'common/targetKinds'
    import {
        type ActivatedTicketTargetInfo,
        api,
        type MyTicketModel,
        PasswordState,
        TargetClickAction,
        TargetKind,
        type TargetSnapshot,
        type TicketRequestModel,
        TicketRequestStatus,
        type TicketRequestTarget,
    } from 'gateway/lib/api'
    import { from, map, type Observable } from 'rxjs'
    import { onMount } from 'svelte'
    import { get } from 'svelte/store'
    import Fa from 'svelte-fa'
    import {
        openTargetsInNewTab,
        openTargetsInNewTabForced,
        serverInfo,
        setOpenTargetsInNewTab,
    } from './lib/store'
    import { openWebDesktopSession, openWebSshSession } from './lib/webSessions'
    import TicketRequestModal, {
        type TicketRequestResult,
    } from './TicketRequestModal.svelte'
    import TicketSecret from './TicketSecret.svelte'

    let instructionsTarget: TargetSnapshot | undefined = $state()
    // The target an in-browser session is being opened for. Opening one can
    // take as long as an administrator takes to approve it, and until then
    // there is nothing else on screen to say the click did anything.
    let openingTarget: TargetSnapshot | undefined = $state()
    let openError: string | undefined = $state()

    const canEditTargets = $derived(
        $serverInfo?.adminPermissions?.targetsEdit ?? false,
    )
    const webClientsEnabled = $derived($serverInfo?.webClientsEnabled ?? true)

    // A session opened with a ticket can't use account endpoints: they
    // answer 401, which sends the browser to the login page.
    const accountSession = $derived(
        !!$serverInfo?.username && !$serverInfo.authorizedViaTicket,
    )
    const ticketsEnabled = $derived(
        accountSession && ($serverInfo?.ticketSelfServiceEnabled ?? false),
    )
    let myTickets: MyTicketModel[] = $state([])
    let myTicketRequests: TicketRequestModel[] = $state([])
    let ticketRequestTargets: TicketRequestTarget[] | undefined = $state()
    // Undefined until known, so nobody is told to use a ticket by mistake.
    // null when the server won't tell, e.g. credential management is off.
    let hasPassword: boolean | null | undefined = $state()
    let ticketModalOpen = $state(false)
    let ticketModalTarget: string | undefined = $state()
    let issuedTicket:
        | { secret: string; target: ActivatedTicketTargetInfo }
        | undefined = $state()
    let ticketNotice: string | undefined = $state()
    let ticketError: string | undefined = $state()
    let ticketBusy = $state(false)
    let now = $state(Date.now())

    interface TargetTicketState {
        active: MyTicketModel[]
        // Set when there is exactly one active ticket.
        single?: MyTicketModel
        approved?: TicketRequestModel
        pending?: TicketRequestModel
        requestable: boolean
        // The server refuses a new request while one is pending, and an
        // approved one should be activated rather than requested again.
        canRequest: boolean
    }

    async function loadTicketState() {
        if (!ticketsEnabled) {
            return
        }
        try {
            const [tickets, requests, targets] = await Promise.all([
                api.getMyTickets(),
                api.getMyTicketRequests(),
                api.getTicketRequestTargets(),
            ])
            myTickets = tickets
            myTicketRequests = requests
            ticketRequestTargets = targets
        } catch (err) {
            ticketError = await stringifyError(err)
        }
    }

    async function loadPasswordState() {
        try {
            const credentials = await api.getMyCredentials()
            hasPassword = credentials.password !== PasswordState.Unset
        } catch {
            hasPassword = null
        }
    }

    $effect(() => {
        if (accountSession && hasPassword === undefined) {
            void loadPasswordState()
        }
    })

    onMount(() => {
        // Pending requests get decided elsewhere, and tickets run out.
        const interval = setInterval(() => {
            now = Date.now()
            if (
                myTicketRequests.some(
                    r => r.status === TicketRequestStatus.Pending,
                ) ||
                myTickets.some(isTicketActive)
            ) {
                void loadTicketState()
            }
        }, 30_000)
        return () => clearInterval(interval)
    })

    $effect(() => {
        if (ticketsEnabled) {
            void loadTicketState()
        }
    })

    function isTicketActive(ticket: MyTicketModel): boolean {
        if (ticket.usesLeft === 0) {
            return false
        }
        return !ticket.expiry || ticket.expiry.getTime() > now
    }

    function ticketStateFor(target: TargetSnapshot): TargetTicketState {
        const requests = myTicketRequests.filter(
            r => r.targetName === target.name,
        )
        const active = myTickets.filter(
            t => t.targetName === target.name && isTicketActive(t),
        )
        const pending = requests.find(
            r => r.status === TicketRequestStatus.Pending,
        )
        const approved = requests.find(
            r => r.status === TicketRequestStatus.Approved && !r.ticketId,
        )
        const requestable =
            ticketRequestTargets?.some(t => t.name === target.name) ?? false
        return {
            active,
            single: active.length === 1 ? active[0] : undefined,
            approved,
            pending,
            requestable,
            canRequest: requestable && !pending && !approved,
        }
    }

    // MySQL clients can't sign in through SSO or web approval: an account
    // without a password reaches these targets with a ticket only.
    function needsTicket(target: TargetSnapshot): boolean {
        return (
            target.kind === TargetKind.MySql &&
            hasPassword === false &&
            ticketStateFor(target).requestable
        )
    }

    function mayNeedTicket(target: TargetSnapshot): boolean {
        return (
            target.kind === TargetKind.MySql &&
            hasPassword === null &&
            ticketStateFor(target).requestable
        )
    }

    function offersTicket(target: TargetSnapshot): boolean {
        return needsTicket(target) || mayNeedTicket(target)
    }

    function requestTicket(target: TargetSnapshot) {
        instructionsTarget = undefined
        ticketNotice = undefined
        ticketError = undefined
        ticketModalTarget = target.name
        ticketModalOpen = true
    }

    async function onTicketRequested(result: TicketRequestResult) {
        if (result.secret && result.target) {
            issuedTicket = { secret: result.secret, target: result.target }
        } else {
            ticketNotice =
                'Your ticket request is pending administrator approval.'
        }
        await loadTicketState()
    }

    async function activateTicket(request: TicketRequestModel) {
        ticketNotice = undefined
        ticketError = undefined
        ticketBusy = true
        try {
            const result = await api.activateTicketRequest({ id: request.id })
            if (result.secret) {
                issuedTicket = { secret: result.secret, target: result.target }
            }
        } catch (err) {
            ticketError = await stringifyError(err)
        } finally {
            await loadTicketState()
            ticketBusy = false
        }
    }

    async function revokeTickets(targetName: string, tickets: MyTicketModel[]) {
        const what =
            tickets.length === 1
                ? `the ticket${tickets[0]?.description ? ` "${tickets[0].description}"` : ''}`
                : `all ${tickets.length} tickets`
        if (
            !confirm(
                `Revoke ${what} for ${targetName}? Clients using it will no longer be able to connect.`,
            )
        ) {
            return
        }
        ticketNotice = undefined
        ticketError = undefined
        ticketBusy = true
        try {
            await Promise.all(
                tickets.map(t => api.deleteMyTicket({ id: t.id })),
            )
        } catch (err) {
            ticketError = await stringifyError(err)
        } finally {
            await loadTicketState()
            ticketBusy = false
        }
    }

    function loadTargets(
        options: LoadOptions,
    ): Observable<PaginatedResponse<TargetSnapshot>> {
        return from(api.getTargets({ search: options.search })).pipe(
            map(result => {
                const items = orderForGroupedList(result, options.search, {
                    groupId: t => t.group?.id,
                    groupName: t => t.group?.name ?? '',
                    name: t => t.name,
                })
                return { items, offset: 0, total: items.length }
            }),
        )
    }

    function urlForTarget(target: TargetSnapshot): string | undefined {
        if (target.kind === TargetKind.Http) {
            const url = new URL(location.origin)
            if (target.externalHost) {
                url.hostname = target.externalHost
            }
            // Keep the configured path on the portal origin, even if it starts with //.
            const defaultHttpPath = target.defaultHttpPath ?? '/'
            const parsedDefaultHttpPath = new URL(
                defaultHttpPath.startsWith('//')
                    ? `.${defaultHttpPath}`
                    : defaultHttpPath,
                location.origin,
            )
            url.pathname = parsedDefaultHttpPath.pathname
            url.search = parsedDefaultHttpPath.search
            url.hash = parsedDefaultHttpPath.hash
            if (!target.externalHost) {
                url.searchParams.set('warpgate-target', target.name)
            }
            return url.href
        } else if (target.kind === TargetKind.Ssh) {
            return `/@warpgate/#/web-ssh/start/${target.id}`
        } else if (
            target.kind === TargetKind.Vnc ||
            target.kind === TargetKind.Rdp
        ) {
            return `/@warpgate/#/web-desktop/start/${target.id}`
        }
    }

    let defaultConnectableTargetAction = $derived.by(() => {
        const targetClickAction = $serverInfo?.targetClickAction
        if (
            !webClientsEnabled ||
            targetClickAction === TargetClickAction.ShowInstructions
        ) {
            return 'instructions' as const
        } else {
            return 'open' as const
        }
    })

    function defaultTargetAction(target: TargetSnapshot): {
        action: () => void
        kind: 'instructions' | 'open'
    } {
        function instructions() {
            return {
                action: () => {
                    instructionsTarget = target
                },
                kind: 'instructions' as const,
            }
        }
        if (target.kind === TargetKind.Http) {
            return {
                action: () => {
                    // biome-ignore lint/style/noNonNullAssertion: .
                    loadURL(urlForTarget(target)!)
                },
                kind: 'open',
            }
        } else if (target.kind === TargetKind.Ssh) {
            if (defaultConnectableTargetAction === 'instructions') {
                return instructions()
            } else {
                return {
                    action: () =>
                        openInBrowser(target, () =>
                            openWebSshSession(target.id),
                        ),
                    kind: 'open',
                }
            }
        } else if (
            target.kind === TargetKind.Vnc ||
            target.kind === TargetKind.Rdp
        ) {
            if (defaultConnectableTargetAction === 'instructions') {
                return instructions()
            } else {
                return {
                    action: () => openWebDesktopSession(target.id),
                    kind: 'open',
                }
            }
        } else {
            return instructions()
        }
    }

    function selectTarget(target: TargetSnapshot) {
        defaultTargetAction(target).action()
    }

    // A target that needs administrator approval holds this until someone
    // decides, and answers 403 if they say no — so it needs both a sign that
    // it is in progress and somewhere for the refusal to land.
    async function openInBrowser(
        target: TargetSnapshot,
        open: () => void | Promise<void>,
    ) {
        openError = undefined
        openingTarget = target
        try {
            await open()
        } catch (err) {
            openError = await stringifyError(err)
        } finally {
            openingTarget = undefined
        }
    }

    function showInstructions(target: TargetSnapshot) {
        instructionsTarget = target
    }

    function loadURL(url: string) {
        // Only HTTP targets navigate via loadURL. Honour the opt-in preference
        // to open them in a new tab (mirrors how SSH/desktop targets already
        // use window.open) so the target list isn't lost.
        if (get(openTargetsInNewTab)) {
            window.open(url, '_blank')
        } else {
            location.href = url
        }
    }

    function groupInfoFromTarget(target: TargetSnapshot) {
        return resolveGroup(target.group)
    }

    const columns: Column<TargetSnapshot>[] = $derived([
        { id: 'name', cell: nameCell, grow: true },
        {
            id: 'ticket',
            label: 'Ticket',
            cell: ticketCell,
            when: ticketsEnabled,
            class: 'small text-end',
        },
        {
            id: 'kind',
            label: 'Type',
            cell: kindCell,
            class: 'text-muted small text-end',
        },
        {
            id: 'action',
            label: 'Default action',
            cell: actionCell,
            hiddenByDefault: true,
            class: 'small',
        },
        { id: 'menu', cell: menuCell, class: 'ps-0' },
    ])
</script>

{#snippet ticketCell(target: TargetSnapshot)}
    {@const state = ticketStateFor(target)}
    <div class="d-flex flex-column align-items-end gap-1">
        {#if state.single}
            {@const ticket = state.single}
            <div class="d-flex align-items-center gap-2">
                <span
                    class="d-inline-flex align-items-center gap-1 text-success text-nowrap"
                >
                    <Fa icon={faTicket} fw />
                    {#if ticket.expiry}
                        Expires <RelativeDate date={ticket.expiry} />
                    {:else}
                        Active
                    {/if}
                </span>
                <Button
                    color="link"
                    size="sm"
                    class="p-0"
                    disabled={ticketBusy}
                    onclick={e => {
                        e.preventDefault()
                        e.stopPropagation()
                        void revokeTickets(target.name, [ticket])
                    }}
                >
                    Revoke
                </Button>
            </div>
        {:else if state.active.length > 1}
            {@const tickets = state.active}
            <Dropdown>
                <DropdownToggle
                    color="link"
                    size="sm"
                    caret
                    class="d-inline-flex align-items-center gap-1 p-0 text-success text-nowrap text-decoration-none"
                    aria-label={`Active tickets for ${target.name}`}
                    onclick={e => {
                        e.preventDefault()
                        e.stopPropagation()
                    }}
                >
                    <Fa icon={faTicket} fw />
                    {tickets.length} active tickets
                </DropdownToggle>
                <DropdownMenu end>
                    {#each tickets as ticket (ticket.id)}
                        <DropdownItem
                            disabled={ticketBusy}
                            onclick={e => {
                                e.preventDefault()
                                e.stopPropagation()
                                void revokeTickets(target.name, [ticket])
                            }}
                        >
                            <div class="d-flex align-items-center gap-4 w-100">
                                <div class="me-auto">
                                    <div>{ticket.description || 'Ticket'}</div>
                                    <small class="text-muted">
                                        {#if ticket.expiry}
                                            Expires
                                            <RelativeDate
                                                date={ticket.expiry}
                                            />
                                        {:else}
                                            No expiry
                                        {/if}
                                    </small>
                                </div>
                                <small class="text-danger">Revoke</small>
                            </div>
                        </DropdownItem>
                    {/each}
                    <DropdownItem divider />
                    <DropdownItem
                        class="text-danger"
                        disabled={ticketBusy}
                        onclick={e => {
                            e.preventDefault()
                            e.stopPropagation()
                            void revokeTickets(target.name, tickets)
                        }}
                    >
                        Revoke all
                    </DropdownItem>
                </DropdownMenu>
            </Dropdown>
        {:else if state.pending}
            <span
                class="d-inline-flex align-items-center gap-1 text-warning text-nowrap"
            >
                <Fa icon={faClock} fw />
                Pending approval
            </span>
        {/if}
        {#if state.approved}
            {@const approved = state.approved}
            <Button
                color="success"
                size="sm"
                class="text-nowrap"
                disabled={ticketBusy}
                onclick={e => {
                    e.preventDefault()
                    e.stopPropagation()
                    void activateTicket(approved)
                }}
            >
                Activate ticket
            </Button>
        {:else if state.canRequest}
            <Button
                color="primary"
                outline
                size="sm"
                class="text-nowrap"
                onclick={e => {
                    e.preventDefault()
                    e.stopPropagation()
                    requestTicket(target)
                }}
            >
                Request ticket
            </Button>
        {/if}
    </div>
{/snippet}

{#snippet nameCell(target: TargetSnapshot)}
    <div class="d-flex align-items-center gap-2">
        {target.name}
    </div>
    {#if target.description}
        <small class="d-block text-muted">
            {target.description}
        </small>
    {/if}
{/snippet}

{#snippet actionCell(target: TargetSnapshot)}
    {const kind = defaultTargetAction(target).kind}
    <div class="d-flex align-items-center gap-1">
        {#if kind === 'instructions'}
            <Fa icon={faClipboard} fw />
            Instructions
        {/if}
        {#if kind === 'open'}
            {#if target.kind === TargetKind.Http}
                <Fa icon={faArrowRight} fw />
                Open
            {/if}
            {#if target.kind === TargetKind.Ssh}
                <Fa icon={faTerminal} fw />
                Open terminal
            {/if}
            {#if target.kind === TargetKind.Rdp ||
                target.kind === TargetKind.Vnc}
                <Fa icon={faDesktop} fw />
                Open desktop
            {/if}
        {/if}
    </div>
{/snippet}

{#snippet kindCell(target: TargetSnapshot)}
    {TARGET_KIND_LABELS[target.kind]}
{/snippet}

{#snippet menuCell(target: TargetSnapshot)}
    <Dropdown>
        <DropdownToggle
            color="link"
            size="sm"
            aria-label={`More actions for ${target.name}`}
            onclick={e => {
                e.preventDefault()
                e.stopPropagation()
            }}
        >
            <Fa icon={faEllipsisV} fw />
        </DropdownToggle>
        <DropdownMenu end>
            {#if target.kind === TargetKind.Ssh && webClientsEnabled}
                <DropdownItem
                    onclick={e => {
                        void openInBrowser(target, () =>
                            openWebSshSession(target.id),
                        )
                        e.preventDefault()
                        e.stopPropagation()
                    }}
                >
                    Web terminal
                </DropdownItem>
            {/if}
            {#if (target.kind === TargetKind.Vnc ||
                target.kind === TargetKind.Rdp) &&
                webClientsEnabled}
                <DropdownItem
                    onclick={e => {
                        openWebDesktopSession(target.id)
                        e.preventDefault()
                        e.stopPropagation()
                    }}
                >
                    Web desktop
                </DropdownItem>
            {/if}
            <DropdownItem
                onclick={e => {
                    showInstructions(target)
                    e.preventDefault()
                    e.stopPropagation()
                }}
            >
                Connection instructions
            </DropdownItem>
            {#if ticketsEnabled && ticketStateFor(target).canRequest}
                <DropdownItem
                    onclick={e => {
                        requestTicket(target)
                        e.preventDefault()
                        e.stopPropagation()
                    }}
                >
                    Request ticket
                </DropdownItem>
            {/if}
            {#if canEditTargets}
                <DropdownItem
                    href={`/@warpgate/admin#/manage/targets/${target.id}`}
                    onclick={e => e.stopPropagation()}
                >
                    Edit target
                </DropdownItem>
            {/if}
        </DropdownMenu>
    </Dropdown>
{/snippet}

{#if $serverInfo?.setupState}
    <GettingStarted setupState={$serverInfo?.setupState} />
{/if}

{#if openingTarget}
    <Alert color="info">
        Connecting to {openingTarget.name}. If this target needs approval, it
        will start once an administrator approves it.
    </Alert>
{/if}

{#if openError}
    <Alert color="danger">{openError}</Alert>
{/if}

{#if ticketNotice}
    <Alert color="info" fade={false}>{ticketNotice}</Alert>
{/if}

{#if ticketError}
    <Alert color="danger" fade={false}>{ticketError}</Alert>
{/if}

<ItemList
    load={loadTargets}
    showSearch={true}
    groupObject={groupInfoFromTarget}
    groupKey={group => group.id}
    storageKey="gateway-targets"
    {columns}
    virtual
>
    {#snippet header(items, groupControls, columnControls)}
        {#if items?.length}
            <ListOverflowMenu {groupControls} {columnControls}>
                <div class="dropdown-header">Preferences</div>
                <DropdownItem>
                    <!-- A disabled input doesn't emit the pointer events the
                    tooltip needs, so the wrapper carries the target id. -->
                    <div id="openTargetsInNewTabSwitch">
                        <Input
                            type="switch"
                            checked={$openTargetsInNewTab}
                            disabled={$openTargetsInNewTabForced}
                            label="Open targets in a new tab"
                            onchange={e =>
                                setOpenTargetsInNewTab(
                                    (e.currentTarget as HTMLInputElement)
                                        .checked,
                                )}
                            onmousedown={e => e.stopPropagation()}
                        />
                    </div>
                    {#if $openTargetsInNewTabForced}
                        <Tooltip
                            delay="250"
                            target="openTargetsInNewTabSwitch"
                            animation
                        >
                            Managed by the administrator
                        </Tooltip>
                    {/if}
                </DropdownItem>
            </ListOverflowMenu>
        {/if}
    {/snippet}
    {#snippet empty()}
        {#if $serverInfo?.setupState}
            {#if $serverInfo?.setupState?.hasTargets}
                <OnboardingHint>
                    You have created a target, but have no access to it. To get
                    access to targets, both your user and the target have to
                    have the same <em>access role</em> assigned to them.
                </OnboardingHint>
            {:else}
                <OnboardingHint>
                    This is your <em>user's homepage</em>. <br>
                    Targets that your user is allowed to access will appear
                    here.
                </OnboardingHint>
            {/if}
        {/if}
        <EmptyState
            title="You don't have access to any targets yet"
            hint={`Ask an administrator to give ${$serverInfo?.username ?? 'your account'} a role with the targets you need.`}
        />
    {/snippet}
    {#snippet groupHeader(group, state)}
        <CollapsibleGroupHeader {group} {state} />
    {/snippet}
    {#snippet item(target, cells)}
        {@const url = urlForTarget(target)}
        <a
            class="list-group-item list-group-item-action target-item gap-3"
            href={url}
            target={target.kind === TargetKind.Http && $openTargetsInNewTab
                ? '_blank'
                : undefined}
            onclick={e => {
                if (e.metaKey || e.ctrlKey) {
                    return
                }
                e.preventDefault()
                e.stopPropagation()
                selectTarget(target)
            }}
            role={url ? undefined : 'button'}
            tabindex={url ? undefined : 0}
            onkeydown={e => {
                // Without an href there is no native activation. Keys from the
                // nested menu toggle and items bubble here and must be left alone.
                if (e.target !== e.currentTarget) {
                    return
                }
                if (!url && (e.key === 'Enter' || e.key === ' ')) {
                    e.preventDefault()
                    selectTarget(target)
                }
            }}
        >
            {@render cells(target)}
        </a>
    {/snippet}
</ItemList>

<Modal
    isOpen={!!instructionsTarget}
    toggle={() => (instructionsTarget = undefined)}
    size="lg"
>
    <ModalBody>
        {#if instructionsTarget && needsTicket(instructionsTarget)}
            <InfoBox icon={faTicket}>
                Your account has no password, so database clients connect to
                <strong>{instructionsTarget.name}</strong> with a ticket.
                {#if ticketStateFor(instructionsTarget).approved}
                    Your ticket request has been approved. Activate it below to
                    get the connection command.
                {:else if ticketStateFor(instructionsTarget).pending}
                    Your ticket request is pending administrator approval; once
                    it is approved, activate it here or from the target list.
                {:else}
                    Request one and the connection command appears once it is
                    issued.
                {/if}
            </InfoBox>
        {:else if instructionsTarget}
            {#if mayNeedTicket(instructionsTarget)}
                <InfoBox icon={faTicket} class="mb-3">
                    If your account has no password (for example, you only sign
                    in through SSO), database clients connect to
                    <strong>{instructionsTarget.name}</strong> with a ticket
                    instead.
                </InfoBox>
            {/if}
            <ConnectionInstructions
                targetName={instructionsTarget.name}
                username={$serverInfo?.username}
                targetKind={instructionsTarget.kind ?? TargetKind.Ssh}
                targetDefaultDatabaseName={instructionsTarget.kind ===
                    TargetKind.MySql ||
                instructionsTarget.kind === TargetKind.Postgres
                    ? instructionsTarget.defaultDatabaseName
                    : undefined}
            />
        {/if}
    </ModalBody>
    <ModalFooter>
        {#if instructionsTarget}
            {@const target = instructionsTarget}
            {@const approvedRequest = ticketStateFor(target).approved}
            {#if offersTicket(target) && approvedRequest}
                <Button
                    color="success"
                    class="d-flex align-items-center justify-content-center gap-2 modal-button"
                    disabled={ticketBusy}
                    onclick={() => {
                        const request = approvedRequest
                        instructionsTarget = undefined
                        void activateTicket(request)
                    }}
                >
                    <Fa icon={faTicket} />
                    Activate ticket
                </Button>
            {/if}
        {/if}
        {#if instructionsTarget &&
            offersTicket(instructionsTarget) &&
            ticketStateFor(instructionsTarget).canRequest}
            {@const ticketTarget = instructionsTarget}
            <Button
                color="primary"
                class="d-flex align-items-center justify-content-center gap-2 modal-button"
                onclick={() => requestTicket(ticketTarget)}
            >
                <Fa icon={faTicket} />
                Request ticket
            </Button>
        {/if}
        {#if instructionsTarget?.kind === TargetKind.Ssh && webClientsEnabled}
            {@const sshTarget = instructionsTarget}
            <Button
                color="primary"
                class="d-flex align-items-center justify-content-center gap-2 modal-button"
                onclick={() =>
                    openInBrowser(sshTarget, () =>
                        openWebSshSession(sshTarget.id),
                    )}
            >
                <Fa icon={faTerminal} />
                Web terminal
            </Button>
        {/if}
        <Button
            color="secondary"
            class="modal-button"
            block
            on:click={() => {
                instructionsTarget = undefined
            }}
        >
            Close
        </Button>
    </ModalFooter>
</Modal>

<TicketRequestModal
    bind:isOpen={ticketModalOpen}
    targets={ticketRequestTargets}
    target={ticketModalTarget}
    onCreated={onTicketRequested}
/>

<Modal
    isOpen={!!issuedTicket}
    toggle={() => (issuedTicket = undefined)}
    size="lg"
>
    <ModalBody>
        {#if issuedTicket}
            <h4 class="mb-3">Ticket for {issuedTicket.target.name}</h4>
            <TicketSecret
                secret={issuedTicket.secret}
                target={issuedTicket.target}
            />
        {/if}
    </ModalBody>
    <ModalFooter>
        <Button
            color="secondary"
            class="modal-button"
            block
            onclick={() => (issuedTicket = undefined)}
        >
            Close
        </Button>
    </ModalFooter>
</Modal>

<style lang="scss">
    .target-item {
        display: flex;
        align-items: center;
        cursor: pointer;
    }
</style>
