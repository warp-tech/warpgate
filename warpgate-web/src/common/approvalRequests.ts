import {
    api,
    type CommandApprovalItem,
    type SessionApprovalItem,
    type TicketRequest,
    TicketRequestStatus,
} from 'admin/lib/api'

const POLL_INTERVAL_MS = 30000

/** Each kind of request has its own permission, so an admin only ever sees what
 * they are allowed to act on. */
export interface ApprovalRequestPermissions {
    canSeeSessions: boolean
    canManageTickets: boolean
}

export interface PendingRequests {
    sessions: SessionApprovalItem[]
    commands: CommandApprovalItem[]
    tickets: TicketRequest[]
}

export async function loadPendingRequests(
    permissions: ApprovalRequestPermissions,
): Promise<PendingRequests> {
    const [sessions, commands, tickets] = await Promise.all([
        permissions.canSeeSessions
            ? api.getSessionApprovals()
            : Promise.resolve([]),
        // Command approvals share the session-approval permission
        permissions.canSeeSessions
            ? api.getCommandApprovals()
            : Promise.resolve([]),
        permissions.canManageTickets
            ? api.getTicketRequests({ status: TicketRequestStatus.Pending })
            : Promise.resolve([]),
    ])
    return { sessions, commands, tickets }
}

/**
 * Calls `onChange` whenever the pending set may have changed, until the
 * returned cleanup runs.
 *
 * The socket only makes updates arrive *sooner*; the interval is what makes the
 * view converge, and it runs regardless of which permissions are held. It
 * covers ticket requests (never pushed), requests that expire or lose their
 * session (not pushed), and a socket that died without saying so — which is
 * also why a dead socket needs no reconnect logic.
 */
export function watchPendingRequests(
    permissions: ApprovalRequestPermissions,
    onChange: () => void,
): () => void {
    if (!permissions.canSeeSessions && !permissions.canManageTickets) {
        return () => {}
    }

    onChange()
    const interval = setInterval(onChange, POLL_INTERVAL_MS)

    const sockets: WebSocket[] = []
    if (permissions.canSeeSessions) {
        for (const path of ['session-approvals', 'command-approvals']) {
            const socket = new WebSocket(
                `wss://${location.host}/@warpgate/admin/api/${path}/changes`,
            )
            socket.addEventListener('message', onChange)
            sockets.push(socket)
        }
    }

    return () => {
        for (const socket of sockets) {
            socket.close()
        }
        clearInterval(interval)
    }
}
