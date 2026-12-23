// Namespaced for the same reason the theme's key is: HTTP targets proxied at
// the portal root share one localStorage with everything the portal proxies.
const COLLAPSE_KEY = 'warpgateSidebarCollapsed'

/** The rail the user chose, or the rail on a window too narrow for labels. */
export function storedSidebarCollapsed(): boolean {
    try {
        const stored = localStorage.getItem(COLLAPSE_KEY)
        if (stored !== null && !isNarrow()) {
            return stored === '1'
        }
    } catch {
        // Storage can throw (private windows, blocked site data).
    }
    return isNarrow()
}

export function storeSidebarCollapsed(collapsed: boolean): void {
    try {
        localStorage.setItem(COLLAPSE_KEY, collapsed ? '1' : '0')
    } catch {
        // Persistence is a convenience; the rail still works without it.
    }
}

function isNarrow(): boolean {
    return window.matchMedia('(max-width: 767px)').matches
}
