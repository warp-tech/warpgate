<script lang="ts">
    /**
     * Overview — screen 11. A NEW route; there was no dashboard before.
     *
     * ── What `/` used to do ──────────────────────────────────────────────
     * `/` rendered Sessions, which also lives at `/status/sessions` — the
     * root was a duplicate of a route the nav already points at. Overview
     * takes `/`, Sessions keeps `/status/sessions`, and nothing is removed.
     *
     * ── Every figure here is exact ───────────────────────────────────────
     * Live sessions       getSessions({ activeOnly: true }).total
     * Active users        distinct usernames across those live sessions,
     *                     over getUsers().length
     * Last 24 hours       the latest HISTORY_LIMIT sessions plus the live
     *                     ones; said on screen when that does not reach back
     *                     the whole day
     * Failed logins (1h)  getSecurityStatus().failedAttemptsLastHour
     * Blocked IPs         getSecurityStatus().blockedIpCount
     *
     * None is a sample or an estimate, which matters because a dashboard is
     * where a number is most likely to be believed without being checked.
     *
     * ── What the mockup shows that the API cannot support ────────────────
     *   I/O throughput + sparkline on each live card — there is no
     *     throughput metric on a session, anywhere.
     *   "Sessions today · +12% vs yday" — getSessions takes offset, limit,
     *     activeOnly, loggedInOnly and username. There is no time filter and
     *     no count by day, so the delta would be invented. The timeline draws
     *     the sessions themselves instead.
     *   "Targets online 41 of 43 · 2 offline" — there is no health or
     *     reachability field on a target. This is the same gap that removed
     *     the Health column from the Targets screen in screen 3. Replaced
     *     with Blocked IPs, which is real and belongs on a security overview.
     *   "TELEMETRY SYNCED" and the per-subsystem attributions in the events
     *     feed — "Auth Daemon", "Identity Engine", "Raft Consensus" — are
     *     invented. Audit entries carry a `text`, a `username` and a
     *     `timestamp`, and that is what the feed renders.
     *
     * ── Permission gating ────────────────────────────────────────────────
     * Each panel is gated on the same key its destination screen uses, and
     * the corresponding request is not issued at all without it — an
     * overview that 403s four times on load would be worse than one that
     * shows less.
     */
    import { api, type LogEntry, type UserSessionSnapshot } from 'admin/lib/api'
    import ProtocolLabel from 'common/ProtocolLabel.svelte'
    import { isWebSignIn } from 'common/protocols'
    import { stringifyError } from 'common/errors'
    import { onMount } from 'svelte'
    import { link, push } from 'svelte-spa-router'
    import 'ui/layout.css'
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import ConfirmDialog from 'ui/ConfirmDialog.svelte'
    import EmptyState from 'ui/EmptyState.svelte'
    import RelativeDate from 'ui/RelativeDate.svelte'
    import Spinner from 'ui/Spinner.svelte'
    import StatusMarker from 'ui/StatusMarker.svelte'
    import { adminPermissions } from '../lib/store'
    import ActivityTimeline from './ActivityTimeline.svelte'

    const REFRESH_MS = 15_000
    const RECENT_LIMIT = 8
    /** Enough to count who is connected, and more than the board lists. */
    const LIVE_LIMIT = 100
    const LIVE_ROWS = 8
    const HISTORY_LIMIT = 200
    const DAY_MS = 24 * 60 * 60 * 1000

    let loading = $state(true)
    // What has been read at least once. A zero is only shown for something
    // that was actually counted: a failed request must not look like quiet.
    let liveKnown = $state(false)
    let historyKnown = $state(false)
    let securityKnown = $state(false)
    let usersKnown = $state(false)
    let error: string | undefined = $state()

    let live: UserSessionSnapshot[] = $state([])
    let history: UserSessionSnapshot[] = $state([])
    let historyTotal = $state(0)
    let now = $state(Date.now())
    let events: LogEntry[] = $state([])
    let liveTotal = $state(0)
    let userTotal = $state(0)
    let failedLastHour = $state(0)
    let blockedIps = $state(0)
    let terminating: UserSessionSnapshot | undefined = $state()

    const canSessions = $derived($adminPermissions.sessionsView)
    const canSecurity = $derived($adminPermissions.configEdit)
    const canUsers = $derived($adminPermissions.usersEdit)

    const activeUsers = $derived(
        new Set(live.map(s => s.username).filter(Boolean)).size,
    )

    const recent = $derived(history.slice(0, RECENT_LIMIT))

    // A connection open for more than the latest sessions reach back is only
    // in the live list.
    const dayOfSessions = $derived([
        ...new Map([...history, ...live].map(s => [s.id, s])).values(),
    ])
    const connections = $derived(
        dayOfSessions
            .flatMap(s =>
                s.targetSessions.map(t => t.ended ?? s.ended ?? new Date(now)),
            )
            .filter(end => end.getTime() >= now - DAY_MS).length,
    )
    const partial = $derived(
        historyTotal > history.length &&
            (history.at(-1)?.started.getTime() ?? 0) > now - DAY_MS,
    )

    const headline = $derived(
        !canSessions
            ? 'Overview'
            : !liveKnown
              ? 'Live sessions could not be checked'
              : liveTotal === 0
                ? 'Nobody is connected right now'
                : liveTotal === 1
                  ? '1 session is live'
                  : `${liveTotal} sessions are live`,
    )

    async function load() {
        error = undefined
        try {
            const results = await Promise.allSettled([
                canSessions
                    ? api
                          .getSessions({ activeOnly: true, limit: LIVE_LIMIT })
                          .then(r => {
                              live = r.items
                              liveTotal = r.total
                              liveKnown = true
                          })
                    : Promise.resolve(),
                canSessions
                    ? api.getSessions({ limit: HISTORY_LIMIT }).then(r => {
                          history = r.items
                          historyTotal = r.total
                          historyKnown = true
                      })
                    : Promise.resolve(),
                canSessions
                    ? api
                          .getLogs({
                              getLogsRequest: {
                                  target: 'audit',
                                  limit: RECENT_LIMIT,
                              },
                          })
                          .then(r => {
                              events = r
                          })
                    : Promise.resolve(),
                canSecurity
                    ? api.getSecurityStatus().then(r => {
                          failedLastHour = r.failedAttemptsLastHour
                          blockedIps = r.blockedIpCount
                          securityKnown = true
                      })
                    : Promise.resolve(),
                canUsers
                    ? api.getUsers().then(r => {
                          userTotal = r.length
                          usersKnown = true
                      })
                    : Promise.resolve(),
            ])
            const failed = results.find(r => r.status === 'rejected')
            if (failed) {
                error = await stringifyError(failed.reason)
            }
        } finally {
            now = Date.now()
            loading = false
        }
    }

    load()

    onMount(() => {
        const t = setInterval(load, REFRESH_MS)
        return () => clearInterval(t)
    })

    /** The target a session is currently on, preferring one that has not ended. */
    function targetOf(session: UserSessionSnapshot): string | undefined {
        const open = session.targetSessions.filter(t => !t.ended)
        const list = open.length ? open : session.targetSessions
        return list.at(-1)?.target?.name
    }

    async function confirmTerminate() {
        const session = terminating
        if (!session) {
            return
        }
        try {
            await api.closeSession({ id: session.id })
            await load()
        } catch (err) {
            error = await stringifyError(err)
        } finally {
            terminating = undefined
        }
    }
</script>

{#if error}
    <div class="banner">
        <Callout tone="danger" title="Could not load the overview">
            {error}
            {#snippet actions()}
                <Button size="compact" click={load}>Retry</Button>
            {/snippet}
        </Callout>
    </div>
{/if}

{#if loading && !live.length && !history.length}
    <div class="loading">
        <Spinner delay={1000} label="Loading overview" />
    </div>
{:else}
    <div class="board wg-ink">
        <div class="board-head">
            <div class="board-title">
                <h1>{headline}</h1>
                {#if canSessions && historyKnown}
                    <p>
                        {connections === 1
                            ? '1 connection'
                            : `${connections} connections`}
                        in the last 24 hours{partial
                            ? `, counting the latest ${HISTORY_LIMIT} sessions`
                            : ''}
                    </p>
                {/if}
            </div>

            <ul class="figures">
                {#if canSessions}
                    <li>
                        <a href="/status/sessions" use:link>
                            <strong class:live={liveTotal > 0}>
                                {liveKnown ? liveTotal : '–'}
                            </strong>
                            <span>Live sessions</span>
                        </a>
                    </li>
                    <li>
                        <div>
                            <strong>
                                {liveKnown ? activeUsers : '–'}
                                {#if canUsers && usersKnown}
                                    <small>&nbsp;of {userTotal}</small>
                                {/if}
                            </strong>
                            <span>Active users</span>
                        </div>
                    </li>
                {/if}
                {#if canSecurity}
                    <li>
                        <a href="/status/login-protection" use:link>
                            <strong class:warning={failedLastHour > 0}>
                                {securityKnown ? failedLastHour : '–'}
                            </strong>
                            <span>Failed logins, last hour</span>
                        </a>
                    </li>
                    <li>
                        <a href="/status/login-protection" use:link>
                            <strong class:danger={blockedIps > 0}>
                                {securityKnown ? blockedIps : '–'}
                            </strong>
                            <span>Blocked IPs</span>
                        </a>
                    </li>
                {/if}
            </ul>
        </div>

        {#if canSessions}
            {#if live.length}
                <ul class="live-list" aria-label="Live sessions">
                    {#each live.slice(0, LIVE_ROWS) as session (session.id)}
                        <li>
                            <StatusMarker kind="live" label="Live" bare />
                            <ProtocolLabel protocol={session.protocol} />
                            <p class="live-who">
                                <span class="wg-mono">
                                    {session.username ?? 'anonymous'}
                                </span>
                                <span class="muted">on</span>
                                <span class="wg-mono">
                                    {targetOf(session) ?? 'no target yet'}
                                </span>
                            </p>
                            <p class="live-from muted">
                                <span class="wg-mono">
                                    {session.remoteAddress}
                                </span>
                                <span>
                                    started
                                    <RelativeDate date={session.started} />
                                </span>
                            </p>
                            <div class="live-actions">
                                <Button
                                    size="compact"
                                    onclick={() =>
                                        push(`/status/sessions/${session.id}`)}
                                >
                                    Details
                                </Button>
                                {#if $adminPermissions.sessionsTerminate}
                                    <Button
                                        size="compact"
                                        variant="destructive"
                                        onclick={() => (terminating = session)}
                                    >
                                        Terminate
                                    </Button>
                                {/if}
                            </div>
                        </li>
                    {/each}
                </ul>
                {#if liveTotal > LIVE_ROWS}
                    <p class="more muted">
                        Showing {Math.min(LIVE_ROWS, live.length)} of
                        {liveTotal}.
                        <a href="/status/sessions" use:link>See the rest</a>
                    </p>
                {/if}
            {/if}

            {#if historyKnown}
                <ActivityTimeline sessions={dayOfSessions} {now} />
            {/if}
        {/if}
    </div>

    {#if canSessions}
        <div class="columns">
            <section class="panel-card">
                <div class="section-head">
                    <h2>Recent sessions</h2>
                    <a href="/status/sessions" use:link>View all</a>
                </div>
                {#if recent.length}
                    <ul class="rows">
                        {#each recent as session (session.id)}
                            <li>
                                <ProtocolLabel protocol={session.protocol} />
                                <a
                                    class="row-main"
                                    href="/status/sessions/{session.id}"
                                    use:link
                                >
                                    <span class="wg-mono">
                                        {session.username ?? 'anonymous'}
                                    </span>
                                    <span class="muted">
                                        {targetOf(session) ?? '—'}
                                    </span>
                                </a>
                                <span class="row-when muted">
                                    <StatusMarker
                                        kind={session.ended ? 'ended' : 'live'}
                                        label={session.ended ? 'Ended' : 'Live'}
                                        bare
                                    />
                                    <RelativeDate date={session.started} />
                                </span>
                            </li>
                        {/each}
                    </ul>
                {:else if historyKnown}
                    <EmptyState size="compact" title="No sessions yet" />
                {:else}
                    <EmptyState
                        size="compact"
                        title="Sessions could not be loaded"
                    />
                {/if}
            </section>

            <section class="panel-card">
                <div class="section-head">
                    <h2>Recent audit events</h2>
                    <a href="/log" use:link>Full log</a>
                </div>
                {#if events.length}
                    <ul class="rows">
                        {#each events as event (event.id)}
                            <li>
                                <div class="event-body">
                                    <span class="event-text">{event.text}</span>
                                    <span class="muted event-meta">
                                        <RelativeDate date={event.timestamp} />
                                        {#if event.username}
                                            by {event.username}
                                        {/if}
                                    </span>
                                </div>
                            </li>
                        {/each}
                    </ul>
                {:else}
                    <EmptyState size="compact" title="No audit events yet" />
                {/if}
            </section>
        </div>
    {:else}
        <EmptyState
            title="Nothing more to show"
            hint="Your admin role does not include permission to view sessions."
        />
    {/if}
{/if}

<ConfirmDialog
    open={!!terminating}
    title="Terminate this session?"
    confirmLabel="Terminate"
    onconfirm={confirmTerminate}
    oncancel={() => (terminating = undefined)}
>
    {#if terminating}
        {@const t = terminating}
        <p class="panel">
            <strong class="wg-mono">{t.username ?? 'anonymous'}</strong>
            is connected to
            <strong class="wg-mono">{targetOf(t) ?? 'a target'}</strong>
            over {t.protocol} from {t.remoteAddress}. The connection drops
            immediately; any recording written so far is kept.
            {#if isWebSignIn(t)}
                They stay signed in to Warpgate, and can reach the target again
                after signing out and back in.
            {/if}
        </p>
    {/if}
</ConfirmDialog>

<style>
    h1 {
        margin: 0;
        font: var(--wg-text-headline-lg);
        text-wrap: balance;
    }

    h2 {
        margin: 0;
        font: var(--wg-text-headline-md);
    }

    .banner,
    .loading {
        margin-bottom: var(--wg-space-lg);
    }

    .loading {
        display: flex;
        justify-content: center;
        padding: var(--wg-space-3xl) 0;
    }

    /* The one ink surface in the page: what is happening at the gate. */
    .board {
        padding: var(--wg-space-xl) var(--wg-space-xl) var(--wg-space-md);
        border-radius: 1rem;
        background: var(--wg-surface);
    }

    .board-head {
        display: flex;
        flex-wrap: wrap;
        align-items: flex-end;
        justify-content: space-between;
        gap: var(--wg-space-lg) var(--wg-space-2xl);
        margin-bottom: var(--wg-space-xl);
    }

    .board-title {
        min-width: 0;
    }

    .board-title p {
        margin: var(--wg-space-xs) 0 0;
        color: var(--wg-text-muted);
    }

    .figures {
        display: flex;
        flex-wrap: wrap;
        gap: var(--wg-space-sm) var(--wg-space-xs);
        list-style: none;
        margin: 0 calc(-1 * var(--wg-space-md));
        padding: 0;
    }

    .figures a,
    .figures li > div {
        display: flex;
        flex-direction: column;
        gap: 2px;
        padding: var(--wg-space-xs) var(--wg-space-md);
        border-radius: var(--wg-radius-md);
        color: inherit;
        text-decoration: none;
    }

    .figures a:hover {
        background: var(--wg-surface-container);
    }

    .figures a:focus-visible {
        outline: var(--wg-focus-ring);
    }

    .figures strong {
        font: 600 1.5rem / 1.875rem var(--wg-font-sans);
        font-variant-numeric: tabular-nums;
    }

    .figures small {
        color: var(--wg-text-subtle);
        font: var(--wg-text-body-md);
    }

    .figures span {
        color: var(--wg-text-muted);
        font: var(--wg-text-label-sm);
    }

    .figures .live,
    .figures .warning {
        color: var(--wg-secondary);
    }

    .figures .danger {
        color: var(--wg-error);
    }

    .live-list {
        display: flex;
        flex-direction: column;
        gap: var(--wg-space-xs);
        list-style: none;
        margin: 0 0 var(--wg-space-xl);
        padding: 0;
    }

    .live-list li {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--wg-space-sm) var(--wg-space-md);
        padding: var(--wg-space-sm) var(--wg-space-md);
        border-radius: var(--wg-radius-md);
        background: var(--wg-surface-container);
    }

    .live-who,
    .live-from {
        display: flex;
        flex-wrap: wrap;
        gap: var(--wg-space-xs) var(--wg-space-sm);
        min-width: 0;
        margin: 0;
        overflow-wrap: anywhere;
    }

    .live-from {
        font: var(--wg-text-label-sm);
    }

    .live-actions {
        display: flex;
        gap: var(--wg-space-sm);
        margin-left: auto;
    }

    .more {
        margin: calc(-1 * var(--wg-space-md)) 0 var(--wg-space-lg);
        font: var(--wg-text-label-sm);
    }

    .columns {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(min(22rem, 100%), 1fr));
        gap: var(--wg-space-lg);
        align-items: start;
        margin-top: var(--wg-space-lg);
    }

    .panel-card {
        min-width: 0;
        padding: var(--wg-space-lg) var(--wg-space-xl) var(--wg-space-sm);
        background: var(--wg-surface-container);
        border: var(--wg-border-width) solid var(--wg-border);
        border-radius: var(--wg-radius-panel);
    }

    .section-head {
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        gap: var(--wg-space-md);
        margin-bottom: var(--wg-space-sm);
    }

    .section-head a {
        font: var(--wg-text-label-md);
        white-space: nowrap;
    }

    .section-head a:focus-visible {
        outline: var(--wg-focus-ring);
        outline-offset: var(--wg-focus-ring-offset);
    }

    .rows {
        list-style: none;
        margin: 0;
        padding: 0;
    }

    .rows li {
        display: flex;
        align-items: center;
        gap: var(--wg-space-md);
        min-height: 2.75rem;
        padding: var(--wg-space-sm) 0;
        border-top: var(--wg-border-width) solid var(--wg-border);
        min-width: 0;
    }

    /* The chips share a width, so the names line up under one another. */
    .rows li > :global(.wg-protocol) {
        flex: none;
        width: 6.5rem;
    }

    .row-main {
        display: flex;
        flex-wrap: wrap;
        gap: var(--wg-space-xs) var(--wg-space-sm);
        align-items: baseline;
        flex: 1 1 8rem;
        min-width: 0;
        overflow-wrap: anywhere;
        color: inherit;
        text-decoration: none;
    }

    .row-main:hover {
        text-decoration: underline;
    }

    .row-main:focus-visible {
        outline: var(--wg-focus-ring);
        outline-offset: var(--wg-focus-ring-offset);
    }

    .row-when {
        display: flex;
        flex: none;
        align-items: center;
        gap: var(--wg-space-sm);
        font: var(--wg-text-label-sm);
    }

    .event-body {
        display: flex;
        flex-direction: column;
        gap: 2px;
        min-width: 0;
    }

    .event-text {
        font: var(--wg-text-label-md);
        overflow-wrap: anywhere;
    }

    .event-meta {
        font: var(--wg-text-label-sm);
    }

    .muted {
        color: var(--wg-text-muted);
    }

    .panel {
        margin: 0;
        color: var(--wg-text-muted);
    }

    @media (max-width: 640px) {
        h1 {
            font: var(--wg-text-headline-lg-mobile);
        }

        /* The state and the time take a line of their own when the names
         * need the width. */
        .rows li {
            flex-wrap: wrap;
        }

        .row-when {
            margin-left: auto;
        }

        .board,
        .panel-card {
            padding-inline: var(--wg-space-lg);
        }
    }
</style>
