<script lang="ts">
    /**
     * A labelled figure: caption, one large number, an optional note.
     *
     * Built once for Tickets (screen 8) and Overview (screen 11) rather than
     * twice — both mockups use the same object and the fork check would have
     * caught the second one anyway.
     *
     * `tone` reuses the shared Tone vocabulary rather than defining a
     * parallel one, so a warning figure is the same amber as a warning
     * Callout, a warning toast and StatusMarker's `pending`. It colours the
     * figure only: the caption and note stay at their normal ink, so a
     * warning card does not become a wall of orange and the colour is never
     * the only thing carrying the meaning — callers pass a `note` that says
     * what the state is in words.
     *
     * Rendered as a <figure>, with the caption as its <figcaption>, so the
     * number is announced with the thing it counts rather than as a loose
     * digit. The caption comes first in the DOM for that reason, and is
     * re-ordered visually with flex.
     */
    import type { Snippet } from 'svelte'
    import { TONES, type Tone } from './tones'

    interface Props {
        label: string
        value: string | number
        /** Short words after the figure — "Verified live", "of 64 provisioned". */
        note?: string
        tone?: Tone | 'neutral'
        class?: string
        /** Trailing element: a badge, a sparkline, a status marker. */
        detail?: Snippet
        /** Where the figure is broken down. Makes the caption a link that
         * covers the card. */
        href?: string
    }

    let {
        label,
        value,
        note,
        tone = 'neutral',
        class: className = '',
        detail,
        href,
    }: Props = $props()
</script>

<figure
    class="wg-stat {className}"
    style:--wg-stat-ink={tone === 'neutral'
        ? 'var(--wg-text)'
        : `var(${TONES[tone].token})`}
>
    <figcaption>
        {#if href}
            <a {href}>{label}</a>
        {:else}
            {label}
        {/if}
    </figcaption>
    <div class="wg-stat-row">
        <span class="wg-stat-value">{value}</span>
        {#if note}
            <span class="wg-stat-note">{note}</span>
        {/if}
        {#if detail}
            <span class="wg-stat-detail">{@render detail()}</span>
        {/if}
    </div>
</figure>

<style>
    .wg-stat {
        display: flex;
        flex-direction: column;
        gap: var(--wg-space-sm);
        margin: 0;
        padding: var(--wg-space-lg);
        background: var(--wg-surface-container);
        /* Decorative panel edge, not a control boundary — divider tier. */
        border: var(--wg-border-width) solid var(--wg-border);
        border-radius: var(--wg-radius-panel);
        min-width: 0;
        position: relative;
    }

    a {
        color: inherit;
        text-decoration: none;
    }

    /* The whole card is the target; the link's name stays the caption. */
    a::after {
        content: '';
        position: absolute;
        inset: 0;
        border-radius: var(--wg-radius-panel);
    }

    a:focus-visible {
        outline: none;
    }

    a:focus-visible::after {
        outline: var(--wg-focus-ring);
        outline-offset: var(--wg-focus-ring-offset);
    }

    .wg-stat:has(a):hover {
        background: var(--wg-surface-container-high);
        border-color: var(--wg-border-strong);
    }

    figcaption {
        font: var(--wg-text-label-sm);
        color: var(--wg-text-muted);
    }

    .wg-stat-row {
        display: flex;
        align-items: baseline;
        flex-wrap: wrap;
        gap: var(--wg-space-sm);
        min-width: 0;
    }

    .wg-stat-value {
        font: var(--wg-text-headline-lg);
        font-variant-numeric: tabular-nums;
        color: var(--wg-stat-ink);
        line-height: 1;
    }

    .wg-stat-note {
        font: var(--wg-text-body-md);
        color: var(--wg-text-muted);
        min-width: 0;
    }

    .wg-stat-detail {
        display: inline-flex;
        align-items: center;
        margin-left: auto;
    }
</style>
