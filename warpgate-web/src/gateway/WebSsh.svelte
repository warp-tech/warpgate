<script lang="ts">
    import {
        faMinus,
        faPlus,
        faTimes,
    } from '@fortawesome/free-solid-svg-icons'
    import { autosave } from 'common/autosave'
    import ConnectionInstructions from 'common/ConnectionInstructions.svelte'
    import { stringifyError } from 'common/errors'
    import { handleReauthError } from 'common/reauth'
    import WebClientStatus from 'common/WebClientStatus.svelte'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import { onDestroy, onMount, tick } from 'svelte'
    import { SvelteMap } from 'svelte/reactivity'
    import Fa from 'svelte-fa'
    import { loadTheme } from 'theme'
    import Button from 'ui/Button.svelte'
    import Input from 'ui/Input.svelte'
    import Menu from 'ui/Menu.svelte'
    import Modal from 'ui/Modal.svelte'
    import Select from 'ui/Select.svelte'
    import {
        api,
        ResponseError,
        type TargetAccount,
        type WebClientSessionInfo,
    } from './lib/api'
    import {
        ReconnectingWebSocket,
        SocketState,
    } from './lib/ReconnectingWebSocket.svelte'
    import type { SessionPhase } from './lib/webClientSession'
    import SshTerminalTab, { THEME } from './WebSshTab.svelte'

    // Match both routes (start & viewer)
    interface Props {
        params: { sessionId?: string; targetId?: string }
    }
    let { params }: Props = $props()

    type ClientMessage =
        | { type: 'open_channel'; cols?: number; rows?: number }
        | { type: 'input'; channel_id: string; data: string }
        | { type: 'resize'; channel_id: string; cols: number; rows: number }
        | { type: 'close_channel'; channel_id: string }
        | { type: 'accept_host_key' }
        | { type: 'reject_host_key' }

    type ServerMessage =
        | ({ type: 'state' } & SessionPhase)
        | { type: 'output'; channel_id: string; data: string }
        | { type: 'channel_opened'; channel_id: string }
        | { type: 'channel_closed'; channel_id: string }
        | { type: 'eof'; channel_id: string }
        | { type: 'exit_status'; channel_id: string; code: number }
        | { type: 'error'; message: string }
        | {
              type: 'host_key_unknown'
              host: string
              port: number
              key_type: string
              key_base64: string
          }

    interface ChannelState {
        id: string
        label: string
        terminalTitle: string | undefined
        closed: boolean
    }

    let channels = new SvelteMap<string, ChannelState>()
    let channelOrder: string[] = $state([])
    let activeChannelId: string | null = $state(null)
    let phase = $state<SessionPhase | null>(null)
    let notice: string | null = $state(null)
    let sessionNotFound = $state(false)
    let opening = $state(false)
    let pendingHostKey: Extract<
        ServerMessage,
        { type: 'host_key_unknown' }
    > | null = $state(null)
    const tabs: Record<string, SshTerminalTab> = {}

    // svelte-ignore state_referenced_locally
    let sessionId = $state(params.sessionId)

    let sessionInfo = $state<WebClientSessionInfo | null>(null)

    const FONT_SIZE_MIN = 8
    const FONT_SIZE_MAX = 32
    const FONT_SIZE_STEP = 1
    let fontSize = autosave('web-ssh:font-size', 14)[0]

    // Optional user-chosen font (e.g. a locally installed Nerd Font), tried
    // before the bundled fallback. Stored per browser, like the font size.
    let fontFamily = autosave('web-ssh:font-family', '')[0]
    let fontFamilyDraft = $state('')
    let showFontSettings = $state(false)

    function zoomIn() {
        fontSize.set(Math.min(FONT_SIZE_MAX, $fontSize + FONT_SIZE_STEP))
    }
    function zoomOut() {
        fontSize.set(Math.max(FONT_SIZE_MIN, $fontSize - FONT_SIZE_STEP))
    }

    let showInstructions = $state(false)

    let ws = $state<ReconnectingWebSocket | undefined>()
    const connected = $derived(
        phase?.phase === 'connected' && ws?.state === SocketState.Connected,
    )

    function startStream() {
        if (!sessionId) {
            return
        }
        ws = new ReconnectingWebSocket({
            url: `wss://${location.host}/@warpgate/api/web-ssh/sessions/${sessionId}/stream`,
            onOpen: () => null,
            onMessage: data =>
                onMessage(JSON.parse(data as string) as ServerMessage),
        })
        ws.connect()
    }

    function send(msg: ClientMessage) {
        ws?.send(JSON.stringify(msg))
    }

    function bytesToBase64(bytes: Uint8Array): string {
        let binary = ''
        const chunkSize = 0x8000
        for (let i = 0; i < bytes.length; i += chunkSize) {
            const chunk = bytes.subarray(i, i + chunkSize)
            binary += String.fromCharCode(...chunk)
        }
        return btoa(binary)
    }

    function requestNewChannel() {
        const size = activeChannelId ? tabs[activeChannelId]?.getSize() : null
        send({
            type: 'open_channel',
            cols: size?.cols ?? 80,
            rows: size?.rows ?? 24,
        })
    }

    function onMessage(msg: ServerMessage) {
        if (!ws) {
            return
        }
        switch (msg.type) {
            case 'state': {
                // the server replays the phase on every attach, so act on transitions only
                const wasConnected = phase?.phase === 'connected'
                phase = msg
                if (
                    msg.phase === 'connected' &&
                    !wasConnected &&
                    channelOrder.length === 0
                ) {
                    requestNewChannel()
                }
                if (msg.phase === 'closed') {
                    ws.close()
                }
                break
            }
            case 'channel_opened':
                openChannel(msg.channel_id)
                break
            case 'output':
                tabs[msg.channel_id]?.write(
                    Uint8Array.from(atob(msg.data), c => c.charCodeAt(0)),
                )
                break
            case 'channel_closed':
            case 'eof': {
                const ch = channels.get(msg.channel_id)
                if (ch) {
                    ch.closed = true
                }
                break
            }
            case 'exit_status': {
                const ch = channels.get(msg.channel_id)
                if (ch) {
                    tabs[msg.channel_id]?.write(
                        Uint8Array.from(
                            `\r\n[Process exited with code ${msg.code}]\r\n`,
                            c => c.charCodeAt(0),
                        ),
                    )
                }
                break
            }
            case 'error':
                notice = msg.message
                break
            case 'host_key_unknown':
                pendingHostKey = msg
                break
        }
    }

    function openChannel(id: string) {
        channels.set(id, {
            id,
            label: `Shell ${channelOrder.length + 1}`,
            terminalTitle: undefined,
            closed: false,
        })
        channelOrder = [...channelOrder, id]
        activeChannelId = id
    }

    async function switchToChannel(id: string) {
        activeChannelId = id
        // wait until visible
        await tick()
        requestAnimationFrame(() => {
            tabs[id]?.fit()
        })
    }

    function closeTab(id: string) {
        send({ type: 'close_channel', channel_id: id })
        channels.delete(id)
        channelOrder = channelOrder.filter(x => x !== id)
        if (activeChannelId === id) {
            activeChannelId = channelOrder[channelOrder.length - 1] ?? null
        }
    }

    function observeResize(node: HTMLElement) {
        const resizeObserver = new ResizeObserver(() => {
            if (activeChannelId) {
                tabs[activeChannelId]?.fit()
            }
        })
        resizeObserver.observe(node)
        return {
            destroy() {
                resizeObserver.disconnect()
            },
        }
    }

    async function disconnect() {
        ws?.close()
        if (sessionId) {
            await api.deleteWebSshSession({ sessionId })
        }
        window.close()
    }

    async function startSession(
        targetId: string,
        accountId?: string,
    ): Promise<void> {
        const { sessionId: id } = await api.createWebSshSession({
            createWebSshSessionBody: { targetId, accountId },
        })
        sessionId = id
        history.replaceState(history.state, '', `#/web-ssh/${id}`)
    }

    // Several accounts authorized for the user on the target (Access Control):
    // they choose one, among their own only (the server checks the choice again,
    // and refuses to pick one for them).
    let accountChoice = $state<{
        targetId: string
        accounts: TargetAccount[]
    } | null>(null)
    let chosenAccount = $state('')

    /** Whether the user has several accounts here, so is asked to choose. */
    async function asksForAccount(targetId: string): Promise<boolean> {
        let accounts: TargetAccount[]
        try {
            accounts = await api.getTargetAccounts({ targetId })
        } catch {
            // Starting the session reports any problem.
            return false
        }
        if (accounts.length < 2) {
            return false
        }
        chosenAccount = accounts[0]?.id ?? ''
        accountChoice = { targetId, accounts }
        return true
    }

    async function reportError(e: unknown): Promise<void> {
        if (await handleReauthError(e)) {
            return
        }
        notice = await stringifyError(e)
        if (e instanceof ResponseError && e.response.status === 404) {
            sessionNotFound = true
        }
    }

    /** Join the session that was started, and stream it. */
    async function attach(): Promise<void> {
        try {
            if (!sessionId) {
                sessionNotFound = true
                return
            }
            sessionInfo = await api.getWebSshSession({ sessionId })
        } catch (e) {
            await reportError(e)
            return
        }
        startStream()
    }

    async function openSession(
        targetId: string,
        accountId?: string,
    ): Promise<void> {
        opening = true
        try {
            await startSession(targetId, accountId)
        } catch (e) {
            opening = false
            await reportError(e)
            return
        }
        opening = false
        await attach()
    }

    async function connectChosen(): Promise<void> {
        if (!accountChoice) {
            return
        }
        const { targetId } = accountChoice
        accountChoice = null
        await openSession(targetId, chosenAccount || undefined)
    }

    onMount(async () => {
        reloadServerInfo()

        if (!sessionId && params.targetId) {
            if (await asksForAccount(params.targetId)) {
                return
            }
            await openSession(params.targetId)
            return
        }
        await attach()
    })

    const originalTitle = document.title
    const windowTitle = $derived.by(() => {
        const activeTerminalTitle = activeChannelId
            ? channels.get(activeChannelId)?.terminalTitle
            : undefined
        const baseTitle = activeTerminalTitle ?? originalTitle
        const targetName = sessionInfo?.targetName
        return targetName ? `${targetName} - ${baseTitle}` : baseTitle
    })
    $effect(() => {
        document.title = windowTitle
    })

    onDestroy(() => {
        ws?.close()
    })

    loadTheme('dark')
</script>

<div
    class="ssh-web-client d-flex flex-column"
    use:observeResize
    style={`background-color: ${THEME.background}`}
>
    <div class="terminal-area flex-grow-1 position-relative">
        {#each channelOrder as id (id)}
            {@const channel = channels.get(id)}
            {#if channel}
                <SshTerminalTab
                    bind:this={tabs[id]}
                    active={id === activeChannelId}
                    fontSize={$fontSize}
                    fontFamily={$fontFamily}
                    readOnly={!connected}
                    onInput={data =>
                        send({
                            type: 'input',
                            channel_id: id,
                            data: bytesToBase64(data),
                        })}
                    onResize={(cols, rows) =>
                        send({ type: 'resize', channel_id: id, cols, rows })}
                    onTitleChange={title => {
                        channels.set(id, {
                            ...channel,
                            terminalTitle: title,
                        })
                    }}
                />
            {/if}
        {/each}
    </div>

    <div class="toolbar d-flex align-items-center gap-2 p-2">
        <div class="tab-bar d-flex align-items-stretch gap-2 flex-grow-1">
            {#each channelOrder as id (id)}
                {@const ch = channels.get(id)}
                {#if ch}
                    <!-- biome-ignore lint/a11y/useSemanticElements: nested -->
                    <div
                        class="tab btn btn-secondary d-flex align-items-center"
                        class:active={id === activeChannelId}
                        tabindex="0"
                        role="button"
                        onclick={() => switchToChannel(id)}
                        onkeydown={e =>
                            e.key === 'Enter' && switchToChannel(id)}
                    >
                        <span class="label"
                            >{ch.terminalTitle ?? ch.label}</span
                        >
                        <button
                            type="button"
                            class="btn btn-link btn-sm close-button"
                            onclick={e => {
                                e.stopPropagation()
                                closeTab(id)
                            }}
                        >
                            <Fa icon={faTimes} />
                        </button>
                    </div>
                {/if}
            {/each}

            {#if connected}
                <button
                    type="button"
                    class="btn btn-secondary px-3"
                    onclick={requestNewChannel}
                >
                    <Fa icon={faPlus} />
                </button>
            {/if}
        </div>

        {#if !opening}
            <div class="me-3">
                <WebClientStatus
                    {phase}
                    socket={ws}
                    {sessionNotFound}
                    {notice}
                />
            </div>
        {/if}

        {#if phase?.phase !== 'closed' && !sessionNotFound}
            <Button variant="destructive" onclick={disconnect}>
                Disconnect
            </Button>
        {/if}

        <!--
          The zoom stepper used to live inside the dropdown as a "disabled
          dropdown item", which announced as an inert menu item containing
          two buttons. It is a toolbar control, so it sits in the toolbar.
        -->
        <fieldset class="zoom">
            <legend class="sr-only">Terminal font size</legend>
            <Button
                variant="ghost"
                size="compact"
                label="Zoom out"
                disabled={$fontSize <= FONT_SIZE_MIN}
                onclick={zoomOut}
            >
                <Fa icon={faMinus} />
            </Button>
            <span class="zoom-value">{$fontSize}px</span>
            <Button
                variant="ghost"
                size="compact"
                label="Zoom in"
                disabled={$fontSize >= FONT_SIZE_MAX}
                onclick={zoomIn}
            >
                <Fa icon={faPlus} />
            </Button>
        </fieldset>

        {#if sessionInfo}
            <Menu
                label="Session options"
                align="end"
                groups={[
                    {
                        items: [
                            {
                                id: 'font',
                                label: 'Terminal font',
                                hint: $fontFamily || undefined,
                                onselect: () => {
                                    fontFamilyDraft = $fontFamily
                                    showFontSettings = true
                                },
                            },
                            {
                                id: 'instructions',
                                label: 'Connect from your machine',
                                onselect: () => {
                                    showInstructions = true
                                },
                            },
                        ],
                    },
                ]}
            />
        {/if}
    </div>
</div>

<Modal
    open={showFontSettings}
    title="Terminal font"
    size="sm"
    onclose={() => (showFontSettings = false)}
>
    <form
        id="wg-web-ssh-font"
        onsubmit={e => {
            e.preventDefault()
            fontFamily.set(fontFamilyDraft.trim())
            showFontSettings = false
        }}
    >
        <Input
            label="Font name"
            placeholder="e.g. JetBrainsMono Nerd Font Mono"
            autocomplete="off"
            hint="Name of a monospace font installed on this computer. Leave empty to use the default font. Saved in this browser only."
            bind:value={fontFamilyDraft}
        />
    </form>

    {#snippet footer()}
        <Button onclick={() => (showFontSettings = false)}>Cancel</Button>
        <Button variant="primary" type="submit" form="wg-web-ssh-font">
            Save
        </Button>
    {/snippet}
</Modal>

{#if sessionInfo}
    <Modal
        open={showInstructions}
        title="Connect to {sessionInfo.targetName}"
        size="lg"
        onclose={() => (showInstructions = false)}
    >
        <ConnectionInstructions
            targetName={sessionInfo.targetName}
            targetKind={sessionInfo.targetKind}
            username={$serverInfo?.username}
        />

        {#snippet footer()}
            <Button onclick={() => (showInstructions = false)}>Close</Button>
        {/snippet}
    </Modal>
{/if}

{#if accountChoice}
    <Modal open title="Choose the account" size="sm" dismissable={false}>
        <p class="account-choice-lede">
            Several accounts on this target are assigned to you. Choose the one
            to sign in as.
        </p>
        <Select
            label="Account"
            options={accountChoice.accounts.map(a => ({
                value: a.id,
                label: a.account,
            }))}
            bind:value={chosenAccount}
        />
        {#snippet footer()}
            <Button variant="ghost" onclick={disconnect}>Cancel</Button>
            <Button variant="primary" onclick={connectChosen}>Connect</Button>
        {/snippet}
    </Modal>
{/if}

{#if pendingHostKey}
    <Modal
        open={true}
        title="Trust this host key?"
        size="md"
        dismissable={false}
    >
        <p class="hostkey-lead">
            There is no trusted {pendingHostKey.key_type} key for the SSH server
            at {pendingHostKey.host}:{pendingHostKey.port}.
        </p>
        <p class="hostkey-lead">
            Either this is the first time you have connected to it, or something
            is intercepting the connection. Confirm the fingerprint below with
            the host's administrator over a channel that does not go through
            Warpgate before accepting it.
        </p>
        <code class="hostkey">
            {pendingHostKey.key_type} {pendingHostKey.key_base64}
        </code>

        {#snippet footer()}
            <Button
                variant="destructive"
                onclick={() => {
                    send({ type: 'reject_host_key' })
                    pendingHostKey = null
                    disconnect()
                }}
            >
                Reject and disconnect
            </Button>
            <Button
                variant="primary"
                onclick={() => {
                    send({ type: 'accept_host_key' })
                    pendingHostKey = null
                }}
            >
                Accept and connect
            </Button>
        {/snippet}
    </Modal>
{/if}

<style lang="scss">
    .account-choice-lede {
        margin: 0 0 var(--wg-space-md);
        color: var(--wg-text-muted);
        font: var(--wg-text-body-md);
    }

    :global(body) {
        margin: 0;
        overflow: hidden;
    }

    .ssh-web-client {
        height: 100vh;
    }

    .toolbar {
        flex-shrink: 0;
        margin: 10px;
        background: black;
        border-radius: 10px;
    }

    .tab-bar {
        overflow-x: auto;
    }

    .terminal-area {
        overflow: hidden;
    }

    .tab {
        padding: 0;

        .label {
            margin: 0.25rem 0 0.25rem 1rem;
        }

        .close-button {
            margin-left: 0.5rem;
        }
    }

    // The stepper left the dropdown, so the pointer-events dance that let
    // buttons work inside a "disabled" dropdown item went with it.
    .zoom {
        margin: 0;
        padding: 0;
        border: 0;
        display: flex;
        align-items: center;
        gap: var(--wg-space-xs);
    }

    .hostkey-lead {
        margin: 0 0 var(--wg-space-sm);
        font: var(--wg-text-body-md);
    }

    .hostkey {
        display: block;
        margin-top: var(--wg-space-md);
        padding: var(--wg-space-sm);
        background: var(--wg-surface-sunken);
        border: var(--wg-border-width) solid var(--wg-border);
        border-radius: var(--wg-radius-sm);
        color: var(--wg-text);
        font: var(--wg-text-code-sm);
        // One unbroken base64 run. Without this it overflows the dialog and
        // the user cannot read the fingerprint they are being asked to check.
        overflow-wrap: anywhere;
    }

    .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        padding: 0;
        margin: -1px;
        overflow: hidden;
        clip-path: inset(50%);
        white-space: nowrap;
        border: 0;
    }

    .zoom-value {
        min-width: 3.5rem;
        text-align: center;
        color: var(--wg-text-muted);
        font: var(--wg-text-label-sm);
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
    }

</style>
