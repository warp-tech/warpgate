<script lang="ts">
    import {
        Dropdown,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'
    import { tagHueClass } from './tagColors'
    import { sortedTags, type Tags, tagText } from './tags'

    interface Props {
        tags: Tags | null | undefined
        onselect?: (text: string) => void
        max?: number
        // Width of the row of badges; as many as fit are shown, up to `max`
        width?: string
    }

    let { tags, onselect, max = 3, width = '100%' }: Props = $props()

    // Room kept for the "+N" button when not every badge fits
    const MORE_WIDTH = 44

    let texts = $derived(
        sortedTags(tags).map(([key, value]) => ({
            key,
            value,
            text: tagText(key, value),
        })),
    )
    let open = $state(false)
    let box = $state<HTMLElement>()
    let row = $state<HTMLElement>()
    let measured = $state<number>()
    let fit = $derived(measured ?? max)

    $effect(() => {
        const el = row
        const outer = box
        if (!el || !outer) {
            return
        }
        const count = Math.min(texts.length, max)
        const measure = () => {
            // A badge may be shrunk to its cap, so go by its content width
            const widths = Array.from(el.children).map(c =>
                Math.min(
                    c.scrollWidth,
                    Number.parseFloat(getComputedStyle(c).maxWidth) ||
                        c.scrollWidth,
                ),
            )
            const gap = Number.parseFloat(getComputedStyle(el).columnGap) || 0
            const fits = (n: number, room: number) =>
                widths.slice(0, n).reduce((sum, w) => sum + w, 0) +
                    gap * Math.max(n - 1, 0) <=
                room
            let n = count
            if (texts.length > count || !fits(n, outer.clientWidth)) {
                while (
                    n > 1 &&
                    !fits(n, outer.clientWidth - MORE_WIDTH - gap)
                ) {
                    n--
                }
            }
            measured = n
        }
        measure()
        const observer = new ResizeObserver(measure)
        observer.observe(outer)
        return () => observer.disconnect()
    })

    // The row is usually a link, and its router listens on the link itself.
    // Svelte's delegated handlers run after that, so these clicks are stopped
    // and handled with plain listeners.
    function contain(node: HTMLElement) {
        const stop = (e: Event) => {
            e.preventDefault()
            e.stopPropagation()
        }
        const onKey = (e: KeyboardEvent) => {
            if (e.key === 'Escape') {
                open = false
            }
        }
        node.addEventListener('click', stop)
        node.addEventListener('keydown', onKey)
        return {
            destroy: () => {
                node.removeEventListener('click', stop)
                node.removeEventListener('keydown', onKey)
            },
        }
    }

    function press(node: HTMLElement, handler: () => void) {
        node.addEventListener('click', handler)
        return { destroy: () => node.removeEventListener('click', handler) }
    }
</script>

{#snippet badge(key: string, value: string, text: string, clipped = false)}
    {#if onselect}
        <button
            type="button"
            class="badge border-0 tag-badge {tagHueClass(key, value)}"
            class:tag-clipped={clipped}
            title={text}
            use:press={() => {
                onselect(text)
                open = false
            }}
        >
            <span class:tag-key={!!value}>{key}</span>
            {#if value}
                <span>{value}</span>
            {/if}
        </button>
    {:else}
        <span
            class="badge tag-badge {tagHueClass(key, value)}"
            class:tag-clipped={clipped}
            title={text}
        >
            <span class:tag-key={!!value}>{key}</span>
            {#if value}
                <span>{value}</span>
            {/if}
        </span>
    {/if}
{/snippet}

<div class="tag-badges" style:width bind:this={box} use:contain>
    <span class="tag-list" bind:this={row}>
        {#each texts.slice(0, max) as { key, value, text }, index (text)}
            {@render badge(key, value, text, index >= fit)}
        {/each}
    </span>
    {#if texts.length > fit}
        <span class="tag-more">
            <Dropdown bind:isOpen={open}>
                <DropdownToggle
                    color="link"
                    class="tag-more-toggle tag-hue-neutral"
                    title="Show all {texts.length} tags"
                    aria-label="Show all {texts.length} tags"
                >
                    +{texts.length - fit}
                </DropdownToggle>
                <DropdownMenu class="tag-more-menu p-2">
                    <div class="d-flex flex-wrap gap-1">
                        {#each texts as { key, value, text } (text)}
                            {@render badge(key, value, text)}
                        {/each}
                    </div>
                </DropdownMenu>
            </Dropdown>
        </span>
    {/if}
</div>

<style lang="scss">
    .tag-badges {
        --tag-pad-y: 0.55em;
        --tag-pad-x: 0.85em;
        --tag-seam: 0.5em;
        --tag-radius: 0.375rem;
        display: flex;
        align-items: center;
        gap: 0.25rem;
        max-width: 100%;
        min-width: 0;
    }

    .tag-list {
        position: relative;
        display: flex;
        flex: 0 1 auto;
        gap: 0.25rem;
        min-width: 0;
        overflow: hidden;
    }

    .tag-more {
        flex: none;
    }

    .tag-badge {
        flex: 0 1 auto;
        min-width: 0;
        display: block;
        max-width: 10rem;
        padding: var(--tag-pad-y) var(--tag-pad-x);
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        font-weight: 400;
        color: var(--tag-fg);
        background-color: var(--tag-bg);
        border-radius: var(--tag-radius);
        box-shadow: inset 0 0 0 1px var(--tag-border);
    }

    .tag-key {
        margin-right: 0.35em;
        color: color-mix(in srgb, var(--tag-fg) 80%, var(--tag-bg));
    }

    // Measured but not shown
    .tag-clipped {
        position: absolute;
        visibility: hidden;
    }

    .tag-clipped {
        position: absolute;
        visibility: hidden;
    }

    :global(.tag-more-toggle.btn) {
        --bs-btn-padding-x: var(--tag-pad-x);
        --bs-btn-padding-y: var(--tag-pad-y);
        --bs-btn-font-size: 0.8em;
        --bs-btn-line-height: 1;
        --bs-btn-border-width: 0;
        --bs-btn-border-radius: var(--tag-radius);
        --bs-btn-font-weight: 400;
        --bs-btn-color: var(--tag-fg);
        --bs-btn-hover-color: var(--tag-fg);
        --bs-btn-active-color: var(--tag-fg);
        --bs-btn-bg: var(--tag-bg);
        --bs-btn-hover-bg: var(--tag-bg);
        --bs-btn-active-bg: var(--tag-bg);
        --bs-btn-border-color: transparent;
        --bs-btn-hover-border-color: transparent;
        --bs-btn-active-border-color: transparent;
        box-shadow: inset 0 0 0 1px var(--tag-border);
        display: inline-block;
        text-decoration: none;
        vertical-align: baseline;
    }

    :global(.tag-more-menu) {
        width: 20rem;
        max-width: 80vw;
        max-height: 12rem;
        overflow-y: auto;

        .tag-badge {
            max-width: 100%;
        }
    }
</style>
