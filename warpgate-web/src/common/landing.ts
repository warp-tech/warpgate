/**
 * Where a signed-in user lands: administrators on the admin overview, everyone
 * else on their targets, unless they were on their way somewhere in particular.
 *
 * None of this grants anything. The admin API refuses anyone without an admin
 * permission; this only avoids sending them to a page that would be empty.
 */
import type { Info } from 'gateway/lib/api'
import { controlPlaneOriginForRedirect } from './controlPlane'

export const PORTAL_HOME = '/@warpgate#/'
export const ADMIN_HOME = '/@warpgate/admin'

/** Any admin permission at all, which is what the admin API asks for. */
export function canAccessAdmin(info: Info | undefined): boolean {
    return Object.values(info?.adminPermissions ?? {}).some(Boolean)
}

export function homeFor(info: Info | undefined): string {
    // Two-factor setup is a portal page and comes before anything else.
    return canAccessAdmin(info) && !info?.needsMfaSetup
        ? ADMIN_HOME
        : PORTAL_HOME
}

/**
 * Whether `next` is only the way in: what signing out, or opening the server's
 * address, leaves behind. Not a page anyone asked for.
 */
export function isFrontDoor(next: string, info: Info | undefined): boolean {
    const url = new URL(next, location.origin)
    if (
        url.origin !== location.origin ||
        url.search ||
        !/^(#\/?|#\/login(\?.*)?)?$/.test(url.hash)
    ) {
        return false
    }
    const path = url.pathname.replace(/\/+$/, '')
    // On an HTTP target's own host, "/" is the target.
    return (
        path === '/@warpgate' ||
        (path === '' && !controlPlaneOriginForRedirect(info))
    )
}

/**
 * `next` if the signed-in user asked for it and may see it, else undefined.
 */
export function destinationFor(
    next: string,
    info: Info | undefined,
): string | undefined {
    if (isFrontDoor(next, info)) {
        return undefined
    }
    const { pathname } = new URL(next, location.origin)
    if (/^\/@warpgate\/admin(\/|$)/.test(pathname) && !canAccessAdmin(info)) {
        return undefined
    }
    return next
}
