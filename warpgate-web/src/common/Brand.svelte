<script lang="ts">
    import { logoUrl } from 'common/helpers'
    import { serverInfo } from 'gateway/lib/store'
    import { onDestroy } from 'svelte'
    import { get } from 'svelte/store'
    import { currentThemeFile } from 'theme'
    import logo from '../../public/assets/brand.svg?raw'
    import mark from '../../public/assets/favicon.svg'

    /** Only the mark, where the wordmark does not fit. */
    let { compact = false }: { compact?: boolean } = $props()

    let element: HTMLElement | undefined = $state()

    let s = currentThemeFile.subscribe(colorizeByTheme)

    function colorize(
        r: number,
        g: number,
        b: number,
        dr: number,
        dg: number,
        db: number,
    ) {
        element?.querySelectorAll('path').forEach((p, idx) => {
            let d = idx
            p.style.fill = `rgb(${r + d * dr}, ${g + d * dg}, ${b + d * db})`
        })
    }

    function colorizeByTheme() {
        // Ink surfaces take the pale letters in either theme.
        if (get(currentThemeFile) === 'light' && !element?.closest('.wg-ink')) {
            colorize(49, 57, 72, -1, 1, 3)
        } else {
            colorize(203, 212, 235, -3, -2, -1)
        }
    }

    $effect(() => {
        // react to logo changes
        if (element) {
            colorizeByTheme()
        }
    })

    onDestroy(s)
</script>

{#if $serverInfo?.logoEtag}
    <img
        class="custom-logo"
        class:compact
        src={logoUrl($serverInfo.logoEtag)}
        alt="Logo"
    >
{:else if compact}
    <img class="mark" src={mark} alt="">
{:else}
    <div bind:this={element} class="brand">
        {@html logo}
    </div>
{/if}

<style lang="scss">
    :global(svg) {
        width: auto;
        display: block;
        max-height: 100%;
    }

    .brand {
        height: 22px;
    }

    // fixed height and max width + object-fit prefer max height while keepng aspect ratio
    .custom-logo {
        display: block;
        height: 32px;
        width: auto;
        max-width: 200px;
        object-fit: contain;
        object-position: left center;
    }

    // An uploaded logo may be drawn for a pale background.
    :global(.wg-ink) .custom-logo {
        padding: 3px 6px;
        border-radius: 4px;
        background: rgb(255 255 255 / 0.94);
    }

    .custom-logo.compact {
        max-width: 24px;
    }

    .mark {
        display: block;
        width: 24px;
        height: 24px;
    }

    // The mark is drawn dark, so on ink it sits on a pale plate.
    :global(.wg-ink) .mark {
        width: 28px;
        height: 28px;
        padding: 3px;
        border-radius: 6px;
        background: rgb(255 255 255 / 0.94);
    }
</style>
