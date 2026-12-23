<script lang="ts">
    /**
     * The last 24 hours of connections: a lane for each protocol, a bar for
     * each connection to a target from when it opened to when it closed. A
     * connection still open runs to the right edge.
     *
     * Lanes keep the order their colours were checked in, and each is named,
     * so colour is never the only thing telling them apart. A lane is one tab
     * stop; the arrow keys walk its connections.
     */
    import type { UserSessionSnapshot } from 'admin/lib/api'
    import {
        kindColor,
        protocolColor,
        protocolIcon,
        protocolKind,
        protocolName,
        TARGET_KIND_LABELS,
        TARGET_KIND_ORDER,
    } from 'common/targetKinds'
    import { link } from 'svelte-spa-router'
    import Icon from 'ui/Icon.svelte'

    interface Props {
        sessions: UserSessionSnapshot[]
        /** The right edge of the window, in ms since the epoch. */
        now: number
    }

    let { sessions, now }: Props = $props()

    const WINDOW_MS = 24 * 60 * 60 * 1000
    /** A connection of a few seconds still has to be seen and pointed at. */
    const MIN_WIDTH = 0.6
    const GAP = 0.25
    const MAX_ROWS = 4
    const TICK_HOURS = 4

    interface Span {
        key: string
        sessionId: string
        protocol: string
        user: string
        target: string
        started: Date
        ended?: Date
        left: number
        width: number
        row: number
    }

    interface Lane {
        name: string
        color: string
        icon?: string
        spans: Span[]
        rows: number
    }

    const from = $derived(now - WINDOW_MS)

    const percent = (time: number) => ((time - from) / WINDOW_MS) * 100

    /** Puts each bar on the first row it does not collide with. */
    function pack(spans: Span[]): number {
        const ends: number[] = []
        for (const span of spans.sort((a, b) => a.left - b.left)) {
            let row = ends.findIndex(end => end + GAP <= span.left)
            if (row === -1) {
                row =
                    ends.length < MAX_ROWS
                        ? ends.length
                        : ends.indexOf(Math.min(...ends))
            }
            span.row = row
            ends[row] = span.left + span.width
        }
        return Math.max(ends.length, 1)
    }

    const lanes: Lane[] = $derived.by(() => {
        const byName = new Map<string, Span[]>()
        for (const session of sessions) {
            for (const access of session.targetSessions) {
                const closed = access.ended ?? session.ended
                const end = closed ? closed.getTime() : now
                if (end < from) {
                    continue
                }
                const start = Math.max(access.started.getTime(), from)
                const width = Math.max(percent(end) - percent(start), MIN_WIDTH)
                const name = protocolName(session.protocol)
                const list = byName.get(name) ?? []
                list.push({
                    key: access.id,
                    sessionId: session.id,
                    protocol: name,
                    user: session.username ?? 'anonymous',
                    target: access.target?.name ?? 'a removed target',
                    started: access.started,
                    ended: closed,
                    left: Math.min(percent(start), 100 - width),
                    width,
                    row: 0,
                })
                byName.set(name, list)
            }
        }

        const order = TARGET_KIND_ORDER.map(k => TARGET_KIND_LABELS[k])
        const rank = (name: string) => {
            const i = order.indexOf(name)
            return i === -1 ? order.length : i
        }
        return [...byName.entries()]
            .sort(([a], [b]) => rank(a) - rank(b))
            .map(([name, spans]) => {
                const kind = protocolKind(name)
                return {
                    name,
                    color: kind ? kindColor(kind) : protocolColor(name),
                    icon: protocolIcon(name),
                    rows: pack(spans),
                    spans,
                }
            })
    })

    const clock = (date: Date) =>
        date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

    /** Whole local hours, so the labels read 08:00 and not 07:43. */
    const ticks = $derived.by(() => {
        const at = new Date(from)
        at.setMinutes(0, 0, 0)
        at.setHours(at.getHours() + 1)
        while (at.getHours() % TICK_HOURS !== 0) {
            at.setHours(at.getHours() + 1)
        }
        const list: { left: number; label: string }[] = []
        while (at.getTime() < now) {
            list.push({ left: percent(at.getTime()), label: clock(at) })
            at.setHours(at.getHours() + TICK_HOURS)
        }
        return list
    })

    function duration(span: Span): string {
        const seconds = Math.max(
            0,
            Math.round(
                ((span.ended?.getTime() ?? now) - span.started.getTime()) /
                    1000,
            ),
        )
        if (seconds < 60) {
            return `${seconds} s`
        }
        const minutes = Math.round(seconds / 60)
        if (minutes < 60) {
            return `${minutes} min`
        }
        return `${Math.floor(minutes / 60)} h ${minutes % 60} min`
    }

    const describe = (span: Span) =>
        `${span.user} to ${span.target}, ${span.protocol}, ` +
        `${clock(span.started)}, ${duration(span)}` +
        (span.ended ? '' : ', still open')

    let tip: { span: Span; lane: number } | undefined = $state()
    /** Which bar of each lane takes the lane's tab stop. */
    let current: Record<string, number> = $state({})

    function onkeydown(event: KeyboardEvent, lane: Lane, index: number) {
        const step =
            event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
        const next = index + step
        if (!step || next < 0 || next >= lane.spans.length) {
            return
        }
        event.preventDefault()
        current[lane.name] = next
        const links = (event.currentTarget as HTMLElement).parentElement
        links?.querySelectorAll<HTMLElement>('a')[next]?.focus()
    }
</script>

{#if lanes.length}
    <div class="timeline">
        {#each lanes as lane, laneIndex (lane.name)}
            <div class="lane" style:--proto={lane.color}>
                <div class="name">
                    {#if lane.icon}
                        <Icon path={lane.icon} size={14} class="lane-icon" />
                    {/if}
                    <span>{lane.name}</span>
                    <span class="count">{lane.spans.length}</span>
                </div>

                <div class="track" style:--rows={lane.rows}>
                    {#each ticks as tick (tick.left)}
                        <span class="gridline" style:left="{tick.left}%"></span>
                    {/each}

                    <div class="spans">
                        {#each lane.spans as span, i (span.key)}
                            <a
                                class="span"
                                class:open={!span.ended}
                                href="/status/sessions/{span.sessionId}"
                                use:link
                                style:left="{span.left}%"
                                style:width="{span.width}%"
                                style:--row={span.row}
                                tabindex={i === (current[lane.name] ?? 0)
                                    ? 0
                                    : -1}
                                onkeydown={e => onkeydown(e, lane, i)}
                                onfocus={() => {
                                    current[lane.name] = i
                                    tip = { span, lane: laneIndex }
                                }}
                                onblur={() => (tip = undefined)}
                                onmouseenter={() =>
                                    (tip = { span, lane: laneIndex })}
                                onmouseleave={() => (tip = undefined)}
                            >
                                <span class="words">{describe(span)}</span>
                            </a>
                        {/each}
                    </div>

                    {#if tip && tip.lane === laneIndex}
                        <!-- The same words are the bar's accessible name. -->
                        <div
                            class="tip"
                            style:--at="{tip.span.left + tip.span.width / 2}%"
                            aria-hidden="true"
                        >
                            <strong>{tip.span.user}</strong>
                            to
                            <strong>{tip.span.target}</strong>
                            <span class="tip-meta">
                                {clock(tip.span.started)}, {duration(tip.span)}
                                {tip.span.ended ? '' : 'and still open'}
                            </span>
                        </div>
                    {/if}
                </div>
            </div>
        {/each}

        <div class="lane axis" aria-hidden="true">
            <div></div>
            <div class="scale">
                {#each ticks as tick, i (tick.left)}
                    {#if tick.left > 3 && tick.left < 90}
                        <span
                            class="tick"
                            class:alternate={i % 2 === 1}
                            class:late={tick.left > 72}
                            style:left="{tick.left}%"
                        >
                            {tick.label}
                        </span>
                    {/if}
                {/each}
                <span class="tick now">Now</span>
            </div>
        </div>
    </div>
{:else}
    <p class="none">No connections in the last 24 hours.</p>
{/if}

<style>
    .timeline {
        display: flex;
        flex-direction: column;
    }

    .lane {
        display: grid;
        grid-template-columns: 8rem minmax(0, 1fr);
        align-items: stretch;
    }

    .name {
        display: flex;
        align-items: center;
        gap: var(--wg-space-sm);
        min-width: 0;
        padding-right: var(--wg-space-lg);
        border-top: var(--wg-border-width) solid var(--wg-border);
        font: var(--wg-text-label-md);
        white-space: nowrap;
    }

    .name :global(.lane-icon) {
        flex: none;
        color: var(--proto);
    }

    .count {
        margin-left: auto;
        color: var(--wg-text-subtle);
        font-variant-numeric: tabular-nums;
    }

    .track {
        position: relative;
        height: calc(var(--rows) * 1rem + 1.25rem);
        border-top: var(--wg-border-width) solid var(--wg-border);
    }

    .gridline {
        position: absolute;
        top: 0;
        bottom: 0;
        width: 1px;
        background: var(--wg-border);
        opacity: 0.6;
    }

    .spans {
        position: absolute;
        inset: 0.625rem 0;
    }

    .span {
        position: absolute;
        top: calc(var(--row) * 1rem + 0.125rem);
        height: 0.75rem;
        min-width: 5px;
        border-radius: 3px;
        background: var(--proto);
        /* A sliver of the board between bars that touch. */
        box-shadow: 0 0 0 1px var(--wg-surface);
    }

    /* The bar's name, for those who cannot see where it sits. */
    .words {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip-path: inset(50%);
        white-space: nowrap;
    }

    /* A larger target than the bar itself. */
    .span::before {
        content: "";
        position: absolute;
        inset: -3px -4px;
    }

    .span:hover {
        filter: brightness(1.25);
    }

    .span:focus-visible {
        outline: var(--wg-focus-ring);
        outline-offset: 2px;
    }

    /* Still open: a live marker where it meets the present. */
    .span.open::after {
        content: "";
        position: absolute;
        top: 50%;
        right: -5px;
        width: 10px;
        height: 10px;
        border: 2px solid var(--wg-surface);
        border-radius: 50%;
        background: var(--wg-state-live);
        transform: translateY(-50%);
        animation: beat 1.8s ease-in-out infinite;
    }

    @keyframes beat {
        50% {
            opacity: 0.35;
        }
    }

    .tip {
        position: absolute;
        z-index: 2;
        bottom: calc(100% - 0.375rem);
        left: clamp(8rem, var(--at), calc(100% - 8rem));
        width: max-content;
        max-width: 16rem;
        padding: var(--wg-space-sm) var(--wg-space-md);
        border: var(--wg-border-width) solid var(--wg-border-strong);
        border-radius: var(--wg-radius-md);
        background: var(--wg-surface-container-highest);
        box-shadow: var(--wg-shadow-overlay);
        font: var(--wg-text-label-sm);
        overflow-wrap: anywhere;
        pointer-events: none;
        transform: translateX(-50%);
    }

    .tip-meta {
        display: block;
        color: var(--wg-text-muted);
        font-variant-numeric: tabular-nums;
    }

    .scale {
        position: relative;
        height: 1.5rem;
        border-top: var(--wg-border-width) solid var(--wg-border-strong);
    }

    .tick {
        position: absolute;
        top: var(--wg-space-xs);
        color: var(--wg-text-subtle);
        font: var(--wg-text-label-sm);
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
        transform: translateX(-50%);
    }

    .now {
        right: 0;
        color: var(--wg-text-muted);
        transform: none;
    }

    .none {
        margin: 0;
        padding: var(--wg-space-xl) 0;
        border-top: var(--wg-border-width) solid var(--wg-border);
        color: var(--wg-text-muted);
    }

    @media (max-width: 640px) {
        .lane {
            grid-template-columns: 6rem minmax(0, 1fr);
        }

        .name {
            padding-right: var(--wg-space-sm);
        }

        .count,
        .tick.alternate,
        .tick.late {
            display: none;
        }
    }

    @media (prefers-reduced-motion: reduce) {
        .span.open::after {
            animation: none;
        }
    }
</style>
