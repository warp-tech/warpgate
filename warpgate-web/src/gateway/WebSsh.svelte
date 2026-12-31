<script lang="ts">
    import {
        faGear,
        faMinus,
        faPlus,
        faTimes,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Button,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import { autosave } from 'common/autosave'
    import ConnectionInstructions from 'common/ConnectionInstructions.svelte'
    import { stringifyError } from 'common/errors'
    import { handleReauthError } from 'common/reauth'
    import WebClientStatus from 'common/WebClientStatus.svelte'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import { onDestroy, onMount, tick } from 'svelte'
    import { fromAction } from 'svelte/attachments'
    import { SvelteMap } from 'svelte/reactivity'
    import Fa from 'svelte-fa'
    import { loadTheme } from 'theme'
    import { api, ResponseError, type WebClientSessionInfo } from './lib/api'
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

    let menuOpen = $state(false)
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

    async function startSession(targetId: string): Promise<void> {
        const { sessionId: id } = await api.createWebSshSession({
            createWebSshSessionBody: { targetId },
        })
        sessionId = id
        history.replaceState(history.state, '', `#/web-ssh/${id}`)
    }

    onMount(async () => {
        reloadServerInfo()

        try {
            if (!sessionId && params.targetId) {
                opening = true
                try {
                    await startSession(params.targetId)
                } finally {
                    opening = false
                }
            }
            if (!sessionId) {
                sessionNotFound = true
                return
            }
            sessionInfo = await api.getWebSshSession({ sessionId })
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
    {@attach fromAction(observeResize)}
    style={`background-color: ${THEME.background}`}
>
    <div class="terminal-area flex-grow-1 position-relative">
        {#each channelOrder as id (id)}
            {const channel = $derived(channels.get(id))}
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
                {const ch = $derived(channels.get(id))}
                {#if ch}
                    <!-- biome-ignore lint/a11y/useSemanticElements: nested -->
                    <div
                        class={[
                            'tab btn btn-secondary d-flex align-items-center',
                            { active: id === activeChannelId },
                        ]}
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
            <Button color="danger" onclick={disconnect}>Disconnect</Button>
        {/if}

        <Dropdown bind:isOpen={menuOpen}>
            <DropdownToggle color="secondary" caret={false}>
                <Fa icon={faGear} />
            </DropdownToggle>
            <DropdownMenu end>
                <div
                    class="dropdown-item disabled font-size-row d-flex align-items-center gap-2"
                >
                    <button
                        type="button"
                        class="btn btn-sm btn-secondary"
                        disabled={$fontSize <= FONT_SIZE_MIN}
                        onclick={() => {
                            zoomOut()
                            menuOpen = true
                        }}
                        aria-label="Zoom out"
                    >
                        <Fa icon={faMinus} />
                    </button>
                    <span class="text-nowrap ms-auto me-auto">
                        {$fontSize}px
                    </span>
                    <button
                        type="button"
                        class="btn btn-sm btn-secondary"
                        disabled={$fontSize >= FONT_SIZE_MAX}
                        onclick={() => {
                            zoomIn()
                            menuOpen = true
                        }}
                        aria-label="Zoom in"
                    >
                        <Fa icon={faPlus} />
                    </button>
                </div>
                {#if sessionInfo}
                    <DropdownItem divider />
                    <DropdownItem
                        onclick={() => {
                            fontFamilyDraft = $fontFamily
                            showFontSettings = true
                            menuOpen = false
                        }}
                    >
                        <div>
                            <div>Terminal font</div>
                            <div class="small">{$fontFamily}</div>
                        </div>
                    </DropdownItem>
                    <DropdownItem
                        onclick={() => {
                            showInstructions = true
                            menuOpen = false
                        }}
                    >
                        Connect from your machine
                    </DropdownItem>
                {/if}
            </DropdownMenu>
        </Dropdown>
    </div>
</div>

<Modal isOpen={showFontSettings} toggle={() => (showFontSettings = false)}>
    <form
        onsubmit={e => {
            e.preventDefault()
            fontFamily.set(fontFamilyDraft.trim())
            showFontSettings = false
        }}
    >
        <ModalBody>
            <label class="form-label" for="web-ssh-font-family">
                Terminal font
            </label>
            <input
                id="web-ssh-font-family"
                class="form-control"
                type="text"
                placeholder="e.g. JetBrainsMono Nerd Font Mono"
                autocomplete="off"
                spellcheck="false"
                bind:value={fontFamilyDraft}
            >
            <div class="form-text">
                Name of a monospace font installed on this computer. Leave empty
                to use the default font. Saved in this browser only.
            </div>
        </ModalBody>
        <ModalFooter>
            <Button
                color="secondary"
                class="modal-button"
                type="button"
                onclick={() => (showFontSettings = false)}
            >
                Cancel
            </Button>
            <Button color="primary" class="modal-button" type="submit">
                Save
            </Button>
        </ModalFooter>
    </form>
</Modal>

{#if sessionInfo}
    <Modal
        isOpen={showInstructions}
        toggle={() => (showInstructions = false)}
        size="lg"
    >
        <ModalBody>
            <ConnectionInstructions
                targetName={sessionInfo.targetName}
                targetKind={sessionInfo.targetKind}
                username={$serverInfo?.username}
            />
        </ModalBody>
        <ModalFooter>
            <Button
                color="secondary"
                class="modal-button"
                onclick={() => (showInstructions = false)}
            >
                Close
            </Button>
        </ModalFooter>
    </Modal>
{/if}

{#if pendingHostKey}
    <Modal isOpen={true} backdrop="static" keyboard={false}>
        <ModalBody>
            <div class="mb-3">
                There is currently no trusted {pendingHostKey.key_type} key for
                the SSH server at {pendingHostKey.host}:{pendingHostKey.port}.
                Trust this key?
            </div>
            <code>{pendingHostKey.key_type} {pendingHostKey.key_base64}</code>
        </ModalBody>
        <ModalFooter>
            <Button
                color="danger"
                class="modal-button"
                onclick={() => {
                    send({ type: 'reject_host_key' })
                    pendingHostKey = null
                    disconnect()
                }}
            >
                Reject and disconnect
            </Button>
            <Button
                color="primary"
                class="modal-button"
                onclick={() => {
                    send({ type: 'accept_host_key' })
                    pendingHostKey = null
                }}
            >
                Accept and connect
            </Button>
        </ModalFooter>
    </Modal>
{/if}

<style lang="scss">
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

    .font-size-row {
        padding: 0.25rem 1rem;
        min-width: 220px;
        pointer-events: none;

        button {
            pointer-events: initial;
        }
    }

</style>
