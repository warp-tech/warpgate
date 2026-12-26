import type { Info } from 'gateway/lib/api'
import { postToExternalUrl } from './helpers'

function isLocalhost(hostname: string): boolean {
    return hostname === 'localhost' || hostname.startsWith('127.')
}

/**
 * undefined if no origin switch needed
 */
export function controlPlaneOriginForRedirect(
    info: Info | undefined,
): string | undefined {
    const host = info?.controlPlaneHost
    if (
        !info ||
        !host ||
        host.toLowerCase() === location.hostname.toLowerCase() ||
        isLocalhost(location.hostname)
    ) {
        return undefined
    }
    return `https://${host}:${info.ports.http ?? 443}`
}

export function onControlPlane(info: Info | undefined, url: URL): string {
    const origin = controlPlaneOriginForRedirect(info)
    if (!origin || !/^\/[@_]warpgate(\/|$)/.test(url.pathname)) {
        return url.href
    }
    return `${origin}${url.pathname}${url.search}${url.hash}`
}

/**
 * A form POST, not a `fetch`. The provider's logout URL contains the ID token
 * and must stay hidden from the page's scripts
 */
export function ssoLogout(
    controlPlaneOrigin: string | undefined,
    blocked?: () => void,
): void {
    postToExternalUrl(
        `${controlPlaneOrigin ?? ''}/@warpgate/api/sso/logout/redirect`,
        blocked,
    )
}
