<script lang="ts">
    import { faCompress, faExpand } from '@fortawesome/free-solid-svg-icons'
    import {
        applyDesktopFrame,
        type DesktopFrame,
        decodeDesktopFrame,
        isIncrementalFrame,
        type PreparedFrame,
        type Rect,
    } from 'common/desktopCanvas'
    import { DesktopClipboard } from 'common/desktopClipboard'
    import { codeToScancode } from 'common/desktopInput'
    import { stringifyError } from 'common/errors'
    import { handleReauthError } from 'common/reauth'
    import WebClientStatus from 'common/WebClientStatus.svelte'
    import { debounceTime, distinctUntilChanged, Subject } from 'rxjs'
    import { onDestroy, onMount } from 'svelte'
    import Fa from 'svelte-fa'
    import { loadTheme } from 'theme'
    import Button from 'ui/Button.svelte'
    import Callout from 'ui/Callout.svelte'
    import Input from 'ui/Input.svelte'
    import Select from 'ui/Select.svelte'
    import { api, ResponseError, type WebClientSessionInfo } from './lib/api'
    import {
        ReconnectingWebSocket,
        SocketState,
    } from './lib/ReconnectingWebSocket.svelte'
    import type { SessionPhase } from './lib/webClientSession'

    // Match both routes (start & viewer)
    interface Props {
        params: { sessionId?: string; targetId?: string }
    }
    let { params }: Props = $props()

    type ServerMessage =
        | ({ type: 'state' } & SessionPhase)
        | { type: 'resize'; width: number; height: number }
        | { type: 'raw_image'; rect: Rect; data: string }
        | { type: 'jpeg_image'; rect: Rect; data: string }
        | { type: 'copy_rect'; dst: Rect; src_x: number; src_y: number }
        | { type: 'cursor'; rect: Rect; data: string }
        | { type: 'clipboard'; text: string }
        | { type: 'bell' }
        | ({ type: 'sign_in' } & SignInRequest)

    /**
     * The server asking for the password of the Windows account to sign in to
     * the target as, once the session is approved: the user's own domain
     * account, or one of the accounts assigned to them. The accounts are the
     * server's to offer; the server checks the answer against them again.
     */
    interface SignInRequest {
        kind: 'domain_account' | 'local_account'
        target: string
        accounts: string[]
        /** Accounts signed in with the target's stored credential: no password. */
        passwordless?: string[]
        error?: string | null
    }

    // svelte-ignore state_referenced_locally
    let sessionId = $state(params.sessionId)

    let canvas: HTMLCanvasElement | undefined = $state()
    let canvasArea: HTMLDivElement | undefined = $state()
    // Gates the fade-in; set on the first painted batch.
    let painted = $state(false)
    // The whole client goes fullscreen, not just the canvas, so the toolbar (and the
    // disconnect button) stays reachable.
    let rootElement: HTMLDivElement | undefined = $state()
    let isFullscreen = $state(false)
    let ctx: CanvasRenderingContext2D | null = null
    let phase = $state<SessionPhase | null>(null)
    let notice: string | null = $state(null)
    let sessionNotFound = $state(false)
    let opening = $state(false)
    let sessionInfo = $state<WebClientSessionInfo | null>(null)

    // A target that signs in with an account the user types the password of
    // asks for it over the session's stream, once the session is approved. The
    // account is chosen from what the server offers, never typed. The password
    // lives in this field only until it is sent, and is never stored.
    let signIn = $state<SignInRequest | null>(null)
    let signInAccount = $state('')
    let signInPassword = $state('')
    let signInChecking = $state(false)
    const signInNeedsPassword = $derived(
        !signIn?.passwordless?.includes(signInAccount),
    )

    // Framebuffer messages are queued off the WS thread and painted in a rAF loop so a
    // burst of updates (e.g. dragging a window) can never block the main thread. Beyond
    // this cap we drop the oldest incremental frames to stay near the live edge.
    const MAX_PENDING_FRAMES = 360
    let pendingFrames: PreparedFrame[] = []
    // Exactly one drain runs at a time, so `pendingFrames` is a true backlog rather than
    // an unbounded pile of in-flight decodes.
    let draining = false
    let rafHandle: number | null = null
    // Latest pointer position, flushed at most once per frame (mousemove fires far faster
    // than we need to forward); button presses/releases are sent immediately.
    let pendingPointer: { x: number; y: number; buttons: number } | null = null

    let ws = $state<ReconnectingWebSocket | undefined>()
    const connected = $derived(
        phase?.phase === 'connected' && ws?.state === SocketState.Connected,
    )

    function startStream() {
        if (!sessionId) {
            return
        }
        ws = new ReconnectingWebSocket({
            url: `wss://${location.host}/@warpgate/api/web-desktop/sessions/${sessionId}/stream`,
            onOpen: () => null,
            onMessage: onWsMessage,
        })
        ws.connect()
    }

    function send(msg: unknown) {
        ws?.send(JSON.stringify(msg))
    }

    const clipboard = new DesktopClipboard(
        text => send({ type: 'clipboard', text }),
        (key, down) => send({ type: 'key_event', ...key, down }),
    )

    function viewportSize(): { width: number; height: number } | null {
        const width = Math.floor(canvasArea?.clientWidth ?? window.innerWidth)
        const height = Math.floor(
            canvasArea?.clientHeight ?? window.innerHeight,
        )
        if (width < 1 || height < 1) {
            return null
        }
        return { width, height }
    }

    interface ViewportSize {
        width: number
        height: number
    }
    // Debounce since every resize is an RDP reactivation
    const resizeRequests = new Subject<ViewportSize>()

    function sendResize(size: ViewportSize) {
        if (!connected) {
            return
        }
        send({ type: 'resize', ...size })
    }

    const resizeSubscription = resizeRequests
        .pipe(
            debounceTime(300),
            distinctUntilChanged(
                (a, b) => a.width === b.width && a.height === b.height,
            ),
        )
        .subscribe(sendResize)

    // Pixel frames arrive as binary (see the backend's `ws_payload`); control messages
    // (connection state, resize, copy-rect, clipboard, error) arrive as JSON text.
    function onWsMessage(data: string | ArrayBuffer) {
        if (!ws) {
            return
        }
        if (typeof data !== 'string') {
            const frame = decodeBinaryFrame(data)
            if (frame) {
                queueFrame(frame)
            }
            return
        }
        const msg = JSON.parse(data) as ServerMessage
        switch (msg.type) {
            case 'sign_in':
                signIn = msg
                signInChecking = false
                if (!msg.accounts.includes(signInAccount)) {
                    signInAccount = msg.accounts[0] ?? ''
                }
                break
            case 'state':
                phase = msg
                // The answer was taken: the session goes on, or is over.
                if (msg.phase !== 'awaiting_approval') {
                    signIn = null
                    signInPassword = ''
                }
                if (msg.phase === 'connected') {
                    const size = viewportSize()
                    if (size) {
                        sendResize(size)
                    }
                }
                if (msg.phase === 'closed') {
                    ws.close()
                }
                break
            case 'clipboard':
                clipboard.onRemoteCopy(msg.text)
                break
            case 'bell':
                break
            default:
                queueFrame(msg)
        }
    }

    // `[kind: u8][x,y,w,h: u16 LE][pixels…]` — the compact binary framing sent for pixels.
    function decodeBinaryFrame(buf: ArrayBuffer): DesktopFrame | null {
        if (buf.byteLength < 9) {
            return null
        }
        const view = new DataView(buf)
        const rect = {
            x: view.getUint16(1, true),
            y: view.getUint16(3, true),
            width: view.getUint16(5, true),
            height: view.getUint16(7, true),
        }
        const data = new Uint8Array(buf, 9)
        switch (view.getUint8(0)) {
            case 1:
                return { type: 'raw_image', rect, data }
            case 2:
                return { type: 'jpeg_image', rect, data }
            case 3:
                // Cursor sprites aren't composited onto the canvas.
                return null
            case 4:
                // Full-canvas base image sent on attach; never shed from the queue.
                return { type: 'png_image', rect, data, keyframe: true }
            case 5:
                // Lossless resend of a region that stopped changing.
                return { type: 'png_image', rect, data }
            default:
                return null
        }
    }

    // Queue a framebuffer message for the next paint. When we fall behind, shed the
    // oldest droppable frame so the backlog (and per-frame work) stays bounded; structural
    // frames (resize / keyframes) are kept.
    function queueFrame(frame: DesktopFrame) {
        pendingFrames.push(decodeDesktopFrame(frame))
        if (pendingFrames.length > MAX_PENDING_FRAMES) {
            const idx = pendingFrames.findIndex(isIncrementalFrame)
            const [dropped] = pendingFrames.splice(idx === -1 ? 0 : idx, 1)
            // Its decode is already running; nothing else will free the bitmap.
            void dropped?.bitmap?.then(bitmap => bitmap?.close())
        }
    }

    // Paint queued frames. Ordering is owned by applyDesktopFrame; awaiting here keeps
    // the backlog honest so shedding in queueFrame measures real lag, and costs no
    // throughput since decodes were started at arrival. A burst can span several frames.
    async function drain() {
        if (draining || !canvas || !ctx) {
            return
        }
        draining = true
        try {
            // Only what had arrived when this drain started: whatever lands mid-drain is
            // the next frame's work, so a backgrounded tab (no rAF) backs up and sheds
            // instead of painting a surface nobody is looking at.
            for (let budget = pendingFrames.length; budget > 0; budget--) {
                const frame = pendingFrames.shift()
                if (!frame) {
                    break
                }
                await applyDesktopFrame(canvas, ctx, frame)
                // Reveal only once there's something to show, so the canvas fades in with
                // the first real content instead of flashing an empty surface.
                if (
                    frame.type === 'raw_image' ||
                    frame.type === 'png_image' ||
                    frame.type === 'jpeg_image'
                ) {
                    painted = true
                }
            }
        } finally {
            draining = false
        }
    }

    // Single rAF loop: keep the painter fed, then forward the latest pointer.
    function tick() {
        void drain()
        if (pendingPointer) {
            send({ type: 'pointer_event', ...pendingPointer })
            pendingPointer = null
        }
        rafHandle = requestAnimationFrame(tick)
    }

    function toggleFullscreen() {
        if (document.fullscreenElement) {
            void document.exitFullscreen()
        } else {
            void rootElement?.requestFullscreen()
        }
    }

    // RFB button mask: bit0=left, bit1=middle, bit2=right
    function rfbButtons(e: MouseEvent): number {
        let mask = 0
        if (e.buttons & 1) {
            mask |= 1
        }
        if (e.buttons & 4) {
            mask |= 2
        }
        if (e.buttons & 2) {
            mask |= 4
        }
        return mask
    }

    function canvasCoords(e: MouseEvent): { x: number; y: number } {
        if (!canvas) {
            return { x: 0, y: 0 }
        }
        const r = canvas.getBoundingClientRect()
        const x = Math.round((e.clientX - r.left) * (canvas.width / r.width))
        const y = Math.round((e.clientY - r.top) * (canvas.height / r.height))
        return { x: Math.max(0, x), y: Math.max(0, y) }
    }

    // Coalesce high-frequency moves: keep only the latest, forwarded once per frame by `tick`.
    function onPointerMove(e: MouseEvent) {
        const { x, y } = canvasCoords(e)
        pendingPointer = { x, y, buttons: rfbButtons(e) }
    }

    // Button transitions must not be delayed or coalesced away, so send them immediately.
    function onPointerButton(e: MouseEvent) {
        clipboard.flush()
        const { x, y } = canvasCoords(e)
        pendingPointer = null
        send({ type: 'pointer_event', x, y, buttons: rfbButtons(e) })
    }

    function onWheel(e: WheelEvent) {
        e.preventDefault()
        const { x, y } = canvasCoords(e)
        // delta is a signed notch count: positive = up / right.
        if (e.deltaY !== 0) {
            send({
                type: 'wheel_event',
                x,
                y,
                vertical: true,
                delta: e.deltaY < 0 ? 1 : -1,
            })
        }
        if (e.deltaX !== 0) {
            send({
                type: 'wheel_event',
                x,
                y,
                vertical: false,
                delta: e.deltaX > 0 ? 1 : -1,
            })
        }
    }

    // Map a KeyboardEvent to an X11 keysym.
    function keysym(e: KeyboardEvent): number | null {
        const special: Record<string, number> = {
            Backspace: 0xff08,
            Tab: 0xff09,
            Enter: 0xff0d,
            Escape: 0xff1b,
            Delete: 0xffff,
            Home: 0xff50,
            ArrowLeft: 0xff51,
            ArrowUp: 0xff52,
            ArrowRight: 0xff53,
            ArrowDown: 0xff54,
            PageUp: 0xff55,
            PageDown: 0xff56,
            End: 0xff57,
            Insert: 0xff63,
            Shift: 0xffe1,
            Control: 0xffe3,
            Alt: 0xffe9,
            Meta: 0xffeb,
            CapsLock: 0xffe5,
            ' ': 0x0020,
        }
        const specialKey = special[e.key]
        if (specialKey) {
            return specialKey
        }
        if (
            e.key.startsWith('F') &&
            e.key.length <= 3 &&
            !Number.isNaN(Number(e.key.slice(1)))
        ) {
            return 0xffbe + (Number(e.key.slice(1)) - 1) // F1 = 0xffbe
        }
        if (e.key.length === 1) {
            // Latin-1 / ASCII keysyms equal the code point
            return e.key.charCodeAt(0)
        }
        return null
    }

    interface ForwardedKey {
        keysym: number | null
        scancode: number | null
        extended: boolean
    }

    const heldKeys = new Map<string, ForwardedKey>()

    // RDP uses scancodes and VNC uses the keysym since RFB has no scancodes
    function onKey(e: KeyboardEvent, down: boolean) {
        // The password prompt types into its own field, not the desktop.
        if (signIn) {
            return
        }
        clipboard.onKey(e, down)
        // The paste combo is left alone so the browser still fires its own `paste`,
        // which is the only way to read the clipboard without a permission prompt.
        // `onPaste` replays the keystroke.
        if (clipboard.isPasteCombo(e)) {
            return
        }
        const ks = keysym(e)
        const scancode = codeToScancode(e.code)
        if (ks === null && !scancode) {
            return
        }
        e.preventDefault()
        let key: ForwardedKey = {
            keysym: ks,
            scancode: scancode?.code ?? null,
            extended: scancode?.extended ?? false,
        }
        if (down) {
            heldKeys.set(e.code, key)
        } else {
            // Letting go of Shift first changes the keysym this key resolves
            // to, and the target would keep holding the one it was sent.
            key = heldKeys.get(e.code) ?? key
            heldKeys.delete(e.code)
        }
        send({ type: 'key_event', ...key, down })
    }

    function releaseHeldKeys() {
        for (const key of heldKeys.values()) {
            send({ type: 'key_event', ...key, down: false })
        }
        heldKeys.clear()
        clipboard.onBlur()
    }

    function onPaste(e: ClipboardEvent) {
        if (!connected) {
            return
        }
        clipboard.onPaste(e)
    }

    async function disconnect() {
        releaseHeldKeys()
        ws?.close()
        if (sessionId) {
            try {
                await api.deleteWebDesktopSession({ sessionId })
            } catch {
                // ignore
            }
        }
        window.close()
    }

    async function startSession(targetId: string): Promise<void> {
        const size = viewportSize()
        const { sessionId: id } = await api.createWebDesktopSession({
            createWebDesktopSessionBody: {
                targetId,
                width: size?.width,
                height: size?.height,
            },
        })
        sessionId = id
        history.replaceState(history.state, '', `#/web-desktop/${id}`)
    }

    function submitSignIn(e: SubmitEvent) {
        e.preventDefault()
        if (!signIn || signInChecking) {
            return
        }
        const password = signInPassword
        // Cleared at once: a refused password is typed again, not edited.
        signInPassword = ''
        if (!password && signInNeedsPassword) {
            signIn = { ...signIn, error: "Enter the account's password" }
            return
        }
        signInChecking = true
        send({ type: 'sign_in', account: signInAccount, password })
    }

    /** Join the session that was started, and stream it. */
    async function attach(): Promise<void> {
        try {
            if (!sessionId) {
                sessionNotFound = true
                return
            }
            sessionInfo = await api.getWebDesktopSession({ sessionId })
        } catch (e) {
            if (await handleReauthError(e)) {
                return
            }
            notice = await stringifyError(e)
            if (e instanceof ResponseError && e.response.status === 404) {
                sessionNotFound = true
            }
            return
        }
        startStream()
    }

    let resizeObserver: ResizeObserver | undefined

    onMount(async () => {
        if (canvas) {
            // Every tile is opaque (the backends force alpha to 255), so skip blending.
            ctx = canvas.getContext('2d', { alpha: false })
        }
        if (canvasArea) {
            resizeObserver = new ResizeObserver(() => {
                const size = viewportSize()
                if (size) {
                    resizeRequests.next(size)
                }
            })
            resizeObserver.observe(canvasArea)
        }
        rafHandle = requestAnimationFrame(tick)
        if (!sessionId && params.targetId) {
            opening = true
            try {
                await startSession(params.targetId)
            } catch (e) {
                if (await handleReauthError(e)) {
                    return
                }
                notice = await stringifyError(e)
                if (e instanceof ResponseError && e.response.status === 404) {
                    sessionNotFound = true
                }
                return
            } finally {
                opening = false
            }
        }
        await attach()
    })

    const originalTitle = document.title
    $effect(() => {
        const targetName = sessionInfo?.targetName
        if (targetName) {
            document.title = `${targetName} - ${originalTitle}`
        }
    })

    onDestroy(() => {
        ws?.close()
        resizeObserver?.disconnect()
        resizeSubscription.unsubscribe()
        if (rafHandle !== null) {
            cancelAnimationFrame(rafHandle)
        }
    })

    loadTheme('dark')
</script>

<svelte:window
    onkeydown={e => onKey(e, true)}
    onkeyup={e => onKey(e, false)}
    onpaste={onPaste}
    onblur={releaseHeldKeys}
/>
<!-- Tracked via the event rather than a local toggle, so leaving fullscreen with Esc
     (which fires no click) still updates the button. -->
<svelte:document
    onfullscreenchange={() => (isFullscreen = !!document.fullscreenElement)}
/>

<div class="desktop-web-client d-flex flex-column" bind:this={rootElement}>
    <div class="toolbar d-flex align-items-center gap-2 p-2">
        <span class="me-auto text-muted small"
            >{sessionInfo?.targetName ?? ''}</span
        >
        {#if !opening && !signIn}
            <div class="me-3">
                <WebClientStatus
                    {phase}
                    socket={ws}
                    {sessionNotFound}
                    {notice}
                />
            </div>
        {/if}
        <button
            type="button"
            class="btn btn-link"
            title={isFullscreen ? 'Exit fullscreen' : 'Fullscreen'}
            onclick={toggleFullscreen}
        >
            <Fa icon={isFullscreen ? faCompress : faExpand} fw />
        </button>
        <Button variant="destructive" size="compact" onclick={disconnect}>
            Disconnect
        </Button>
    </div>

    <div
        bind:this={canvasArea}
        class="canvas-area flex-grow-1 d-flex align-items-center justify-content-center"
    >
        <canvas
            bind:this={canvas}
            class:painted
            tabindex="0"
            onmousemove={onPointerMove}
            onmousedown={onPointerButton}
            onmouseup={onPointerButton}
            onwheel={onWheel}
            oncontextmenu={e => e.preventDefault()}
        ></canvas>

        {#if signIn}
            <form
                class="sign-in-prompt"
                autocomplete="off"
                aria-labelledby="sign-in-prompt-title"
                onsubmit={submitSignIn}
            >
                <h1 id="sign-in-prompt-title">
                    {signIn.kind === 'domain_account'
                        ? 'Active Directory Authentication'
                        : `Sign in to ${signIn.target}`}
                </h1>
                <p class="sign-in-lede">
                    {#if signIn.kind === 'domain_account'}
                        This target signs you in to Windows as yourself. Enter
                        your domain password to connect: it is used for this
                        connection only and is never saved.
                    {:else}
                        Choose one of the Windows accounts assigned to you, and
                        enter its password to connect: it is used for this
                        connection only and is never saved.
                    {/if}
                </p>
                {#if signIn.accounts.length > 1}
                    <Select
                        label="Account"
                        options={signIn.accounts.map(a => ({
                            value: a,
                            label: a,
                        }))}
                        bind:value={signInAccount}
                        disabled={signInChecking}
                    />
                {:else}
                    <div class="sign-in-account">
                        <span class="sign-in-account-label">Account</span>
                        <span class="wg-mono">{signInAccount}</span>
                    </div>
                {/if}
                {#if signInNeedsPassword}
                    <Input
                        type="password"
                        label={signIn.kind === 'domain_account'
                            ? 'Domain password'
                            : 'Password'}
                        bind:value={signInPassword}
                        autocomplete="off"
                        autofocus
                        disabled={signInChecking}
                        error={signIn.error ?? undefined}
                    />
                {:else}
                    <p class="sign-in-lede">
                        No password needed: Warpgate signs this account in with
                        the target's stored credential.
                    </p>
                    {#if signIn.error}
                        <Callout tone="danger" title="Could not connect">
                            {signIn.error}
                        </Callout>
                    {/if}
                {/if}
                <div class="sign-in-actions">
                    <Button variant="ghost" onclick={disconnect}>Cancel</Button>
                    <Button
                        variant="primary"
                        type="submit"
                        disabled={signInChecking}
                    >
                        {signInChecking ? 'Connecting...' : 'Connect'}
                    </Button>
                </div>
            </form>
        {/if}
    </div>
</div>

<style lang="scss">
    :global(body) {
        margin: 0;
        overflow: hidden;
    }

    .desktop-web-client {
        height: 100vh;
        background: black;
    }

    .toolbar {
        flex-shrink: 0;
        margin: 10px;
        background: black;
        border-radius: 10px;
    }

    .canvas-area {
        position: relative;
        overflow: auto;
    }

    .sign-in-prompt {
        position: absolute;
        top: 50%;
        left: 50%;
        transform: translate(-50%, -50%);
        display: flex;
        flex-direction: column;
        gap: var(--wg-space-md);
        width: min(26rem, calc(100% - 2rem));
        padding: var(--wg-space-lg);
        border: var(--wg-border-width) solid var(--wg-border);
        border-radius: var(--wg-radius-panel);
        background: var(--wg-surface-container);
        color: var(--wg-text);

        h1 {
            margin: 0;
            font: var(--wg-text-headline-md);
        }
    }

    .sign-in-lede {
        margin: 0;
        color: var(--wg-text-muted);
        font: var(--wg-text-body-md);
    }

    .sign-in-account {
        display: flex;
        flex-direction: column;
        gap: var(--wg-space-xs);
    }

    .sign-in-account-label {
        color: var(--wg-text-muted);
        font: var(--wg-text-label-md);
    }

    .sign-in-actions {
        display: flex;
        justify-content: flex-end;
        gap: var(--wg-space-sm);
    }

    canvas {
        image-rendering: pixelated;
        max-width: 100%;
        max-height: 100%;
        outline: none;

        // Hidden until the first frame is painted, so the desktop eases in instead of
        // snapping from a blank surface.
        opacity: 0;
        transition: opacity 0.5s ease-in-out;

        &.painted {
            opacity: 1;
        }
    }
</style>
