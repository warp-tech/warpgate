<script lang="ts">
    import type { AdminPermissions } from 'gateway/lib/api'
    /**
     * Admin shell: sidebar + top bar + content canvas + command palette.
     *
     * Mounted by admin/AppNew.svelte, which wraps every admin route in it.
     *
     * The content canvas is capped at 1600px and padded 24px, per DESIGN.md.
     */
    import { type Snippet, tick } from 'svelte'
    import ToastHost from 'ui/ToastHost.svelte'
    import {
        CREATE_ACTIONS,
        NAVIGATION_ACTIONS,
        permittedActions,
    } from './actions'
    import type { Crumb } from './Breadcrumbs.svelte'
    import CommandPalette, { type PaletteEntity } from './CommandPalette.svelte'
    import { loadPaletteEntities } from './entities'
    import { NAV_SECTIONS, permittedSections } from './navItems'
    import Sidebar from './Sidebar.svelte'
    import { storedSidebarCollapsed } from './sidebarState'
    import TopBar from './TopBar.svelte'

    interface Props {
        permissions: AdminPermissions
        /** Current SPA path, e.g. "/config/targets/abc". */
        path: string
        crumbs?: Crumb[]
        /** Injected for the styleguide; the app omits it and fetches for real. */
        loadEntities?: typeof loadPaletteEntities
        /** Told whether only the icon rail is showing. */
        brand?: Snippet<[boolean]>
        trailing?: Snippet
        children?: Snippet
    }

    let {
        permissions,
        path,
        crumbs = [],
        loadEntities = loadPaletteEntities,
        brand,
        trailing,
        children,
    }: Props = $props()

    let collapsed = $state(storedSidebarCollapsed())
    let paletteOpen = $state(false)

    // Below the compact breakpoint the sidebar is a drawer over the page: a
    // rail beside the content leaves a phone too little room for either.
    const narrowQuery = window.matchMedia('(max-width: 767px)')
    let narrow = $state(narrowQuery.matches)
    let drawerOpen = $state(false)
    let menuButton: HTMLButtonElement | undefined = $state()

    $effect(() => {
        const onchange = () => {
            narrow = narrowQuery.matches
            drawerOpen = false
            // A window that loaded narrow must not stay on the rail once wide.
            collapsed = storedSidebarCollapsed()
        }
        narrowQuery.addEventListener('change', onchange)
        return () => narrowQuery.removeEventListener('change', onchange)
    })

    // Choosing a destination closes the drawer.
    $effect(() => {
        void path
        drawerOpen = false
    })

    // The page behind is inert while the drawer is open, so focus has to be
    // moved in, and handed back to the button that opened it on the way out.
    async function openDrawer() {
        drawerOpen = true
        await tick()
        document
            .querySelector<HTMLAnchorElement>('.wg-sidebar .wg-nav-link')
            ?.focus()
    }

    async function closeDrawer() {
        drawerOpen = false
        await tick()
        menuButton?.focus()
    }

    function onkeydown(event: KeyboardEvent) {
        if (drawerOpen && event.key === 'Escape') {
            closeDrawer()
        }
    }
    let entities: PaletteEntity[] = $state([])
    let entitiesLoading = $state(false)
    let entitiesLoaded = false

    const sections = $derived(permittedSections(NAV_SECTIONS, permissions))
    const actions = $derived(
        permittedActions(
            [...NAVIGATION_ACTIONS, ...CREATE_ACTIONS],
            permissions,
        ),
    )

    async function onPaletteOpen() {
        if (entitiesLoaded) {
            return
        }
        entitiesLoaded = true
        entitiesLoading = true
        try {
            const result = await loadEntities(permissions)
            entities = result.entities
        } finally {
            entitiesLoading = false
        }
    }
</script>

<svelte:window {onkeydown} />

<div class="wg-shell">
    {#if narrow}
        <div class="wg-drawer" class:wg-drawer-open={drawerOpen}>
            <Sidebar {sections} {path} {brand} drawer />
        </div>
        {#if drawerOpen}
            <button
                type="button"
                class="wg-scrim"
                aria-label="Close menu"
                onclick={closeDrawer}
            ></button>
        {/if}
    {:else}
        <Sidebar {sections} {path} bind:collapsed {brand} />
    {/if}

    <div class="wg-shell-main" inert={drawerOpen}>
        <TopBar
            {crumbs}
            onopenPalette={() => (paletteOpen = true)}
            onopenMenu={narrow ? openDrawer : undefined}
            bind:menuButton
            {trailing}
        />

        <!--
          The landmark the skip link targets, and the thing a screen reader
          user jumps to. tabindex="-1" makes it programmatically focusable
          without adding a tab stop.
        -->
        <main id="wg-main" tabindex="-1">
            <div class="wg-canvas">
                {@render children?.()}
            </div>
        </main>
    </div>
</div>

<CommandPalette
    bind:open={paletteOpen}
    {actions}
    {entities}
    loading={entitiesLoading}
    onopen={onPaletteOpen}
/>

<ToastHost />

<style>
    .wg-shell {
        display: flex;
        min-height: 100vh;
        background: var(--wg-surface);
        color: var(--wg-text);
    }

    .wg-shell-main {
        display: flex;
        flex-direction: column;
        flex: 1 1 auto;
        min-width: 0;
    }

    main {
        flex: 1 1 auto;
        min-width: 0;
    }

    main:focus-visible {
        outline: var(--wg-focus-ring);
        outline-offset: calc(-1 * var(--wg-focus-ring-width));
    }

    .wg-canvas {
        max-width: var(--wg-content-max);
        margin: 0 auto;
        padding: var(--wg-content-padding);
    }

    .wg-drawer {
        position: fixed;
        inset: 0 auto 0 0;
        z-index: 30;
        /* Hidden rather than only moved away: its links must also leave the
         * tab order. */
        visibility: hidden;
        transform: translateX(-100%);
        transition:
            transform var(--wg-duration-normal) var(--wg-easing),
            visibility 0s var(--wg-duration-normal);
    }

    .wg-drawer-open {
        visibility: visible;
        transform: none;
        transition: transform var(--wg-duration-normal) var(--wg-easing);
    }

    .wg-scrim {
        position: fixed;
        inset: 0;
        z-index: 20;
        border: 0;
        padding: 0;
        background: rgb(0 0 0 / 0.5);
        cursor: pointer;
    }

    @media (max-width: 767px) {
        .wg-canvas {
            padding: var(--wg-margin-mobile);
        }
    }
</style>
