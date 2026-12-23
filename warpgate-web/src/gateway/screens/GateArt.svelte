<script lang="ts">
    /**
     * The sign-in page's drawing: every protocol's lane coming into one gate,
     * and a single checked line going on. It draws itself once, when the page
     * opens. Decorative: the words beside it say the same.
     */
    import {
        kindColor,
        TARGET_KIND_LABELS,
        TARGET_KIND_ORDER,
    } from 'common/targetKinds'

    const WIDTH = 480
    const GATE_X = 372
    const MIDDLE = 140
    const SPACING = 40
    const START_X = 112

    const lanes = TARGET_KIND_ORDER.map((kind, i) => {
        const y = 20 + i * SPACING
        // Straight from the name, then bending in to meet at the gate.
        const out = MIDDLE + (i - 3) * 9
        return {
            kind,
            y,
            path: `M${START_X} ${y}H190C270 ${y} 290 ${out} ${GATE_X} ${out}`,
        }
    })
</script>

<svg class="art" viewBox="0 0 {WIDTH} 280" aria-hidden="true" focusable="false">
    {#each lanes as lane, i (lane.kind)}
        <g style:--proto={kindColor(lane.kind)} style:--i={i}>
            <text x="0" y={lane.y + 4}>{TARGET_KIND_LABELS[lane.kind]}</text>
            <circle cx={START_X} cy={lane.y} r="4" />
            <path d={lane.path} pathLength="1" />
        </g>
    {/each}
    <rect class="gate" x={GATE_X} y="86" width="14" height="108" rx="7" />
    <path class="out" d="M{GATE_X + 14} {MIDDLE}H{WIDTH - 8}" pathLength="1" />
    <circle class="end" cx={WIDTH - 8} cy={MIDDLE} r="7" />
</svg>

<style>
    .art {
        display: block;
        width: 100%;
        height: auto;
    }

    text {
        fill: var(--wg-text-muted);
        font: var(--wg-text-label-md);
    }

    circle {
        fill: var(--proto);
    }

    path {
        fill: none;
        stroke: var(--proto);
        stroke-width: 2.5;
        stroke-linecap: round;
        stroke-dasharray: 1;
        animation: draw 900ms var(--wg-easing) both;
        animation-delay: calc(var(--i) * 70ms);
    }

    .gate {
        fill: var(--wg-on-surface);
    }

    .out {
        stroke: var(--wg-on-surface);
        stroke-width: 4;
        animation-delay: 1100ms;
        animation-duration: 450ms;
    }

    .end {
        fill: var(--wg-tertiary);
    }

    @keyframes draw {
        from {
            stroke-dashoffset: 1;
        }
    }

    @media (prefers-reduced-motion: reduce) {
        path {
            animation: none;
        }
    }
</style>
