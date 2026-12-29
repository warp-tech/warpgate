<script lang="ts">
    import {
        api,
        type ConnectionSecurity,
        PostQuantumTargetProtocol,
        Protocol,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import { withMember } from 'common/helpers'
    import { link } from 'common/link'
    import { TARGET_KIND_LABELS } from 'common/targetKinds'
    import { untrack } from 'svelte'

    interface Props {
        clients: Protocol[]
        targets: PostQuantumTargetProtocol[]
        sshPostQuantumHostKey: boolean
    }

    let {
        clients = $bindable(),
        targets = $bindable(),
        sshPostQuantumHostKey,
    }: Props = $props()

    // SOCKS is the one protocol without a target kind of its own
    const PROTOCOLS: Exclude<Protocol, 'Socks'>[] = [
        Protocol.Http,
        Protocol.Ssh,
        Protocol.Kubernetes,
        Protocol.MySql,
        Protocol.Postgres,
        Protocol.Rdp,
        Protocol.Vnc,
    ]

    function targetProtocol(
        protocol: Protocol,
    ): PostQuantumTargetProtocol | undefined {
        return Object.values(PostQuantumTargetProtocol).find(
            candidate => candidate === protocol,
        )
    }

    let connection: ConnectionSecurity | undefined = $state()
    let connectionLoaded = $state(false)

    api.getConnectionSecurity()
        .then(result => {
            connection = result
        })
        // An unknown connection is treated as not post-quantum
        .catch(() => undefined)
        .finally(() => {
            connectionLoaded = true
        })

    // This UI is an HTTP client. Requiring a post-quantum key exchange from
    // HTTP clients over a connection without one would lock it out. The
    // server compares against the saved value, not the switch's current state
    const httpClientsSaved = untrack(() => clients.includes(Protocol.Http))
    const httpClientsLockOut = $derived(
        !httpClientsSaved && !connection?.postQuantum,
    )
</script>

{#snippet toggle(
    label: string,
    checked: boolean,
    disabled: boolean,
    set?: (on: boolean) => void,
)}
    <div class="form-check form-switch mb-0">
        <input
            type="checkbox"
            class="form-check-input"
            aria-label={label}
            {checked}
            {disabled}
            onchange={e => set?.(e.currentTarget.checked)}
        >
    </div>
{/snippet}

<table class="table table-sm align-middle w-auto mb-2">
    <thead>
        <tr>
            <th scope="col" class="fw-normal text-body-secondary pe-5">
                Protocol
            </th>
            <th scope="col" class="fw-normal text-body-secondary pe-5">
                Clients &rarr; Warpgate
            </th>
            <th scope="col" class="fw-normal text-body-secondary">
                Warpgate &rarr; Targets
            </th>
        </tr>
    </thead>
    <tbody>
        {#each PROTOCOLS as protocol (protocol)}
            {const label = $derived(TARGET_KIND_LABELS[protocol])}
            {const target = $derived(targetProtocol(protocol))}
            {const lockOut = $derived(
                protocol === Protocol.Http && httpClientsLockOut,
            )}
            <tr>
                <th scope="row" class="fw-normal pe-5">{label}</th>
                <td class="pe-5">
                    {@render toggle(
                        `Require post-quantum key exchange from ${label} clients`,
                        clients.includes(protocol),
                        lockOut,
                        on => (clients = withMember(clients, protocol, on)),
                    )}
                </td>
                <td>
                    {#if target}
                        {@render toggle(
                            `Require post-quantum key exchange to ${label} targets`,
                            targets.includes(target),
                            false,
                            on => (targets = withMember(targets, target, on)),
                        )}
                    {:else}
                        {@render toggle(
                            `${label} targets have no post-quantum key exchange`,
                            false,
                            true,
                        )}
                    {/if}
                </td>
            </tr>
        {/each}
        <tr>
            <th scope="row" class="fw-normal pe-5">SOCKS / TCP</th>
            <td class="pe-5">
                <!-- A value set through the API refuses every SOCKS client. It can be cleared here -->
                {@render toggle(
                    'SOCKS clients have no post-quantum key exchange',
                    clients.includes(Protocol.Socks),
                    !clients.includes(Protocol.Socks),
                    on => (clients = withMember(clients, Protocol.Socks, on)),
                )}
            </td>
            <td>
                {@render toggle(
                    'TCP targets have no post-quantum key exchange',
                    false,
                    true,
                )}
            </td>
        </tr>
    </tbody>
</table>

<HelpText>
    When enabled, connections without post-quantum key exchange support are
    refused. SOCKS clients, VNC targets and TCP targets do not support PQ
    crypto. Connections that are already open stay open.
</HelpText>
{#if clients.includes(Protocol.Ssh) && !sshPostQuantumHostKey}
    <HelpText>
        SSH clients are not offered the post-quantum host key, so they still
        verify Warpgate by a classical signature. It is switched on under
        <a href="/config/parameters/ssh" {@attach link}>SSH</a>
        &gt; Host keys.
    </HelpText>
{/if}
{#if connectionLoaded}
    <HelpText>
        {#if connection}
            This connection:
            <span
                class={connection.postQuantum ? 'text-success' : 'text-danger'}
            >
                {connection.tlsVersion}
                {#if connection.keyExchange}
                    / {connection.keyExchange}
                {/if}
                {#if connection.postQuantum}
                    (post-quantum)
                {:else}
                    (not post-quantum)
                {/if}
            </span>
        {:else if httpClientsLockOut}
            This connection's key exchange could not be determined. The HTTP
            client enforcement switch is disabled to prevent you from locking
            yourself out.
        {/if}
    </HelpText>

    {#if connection && httpClientsLockOut}
        <HelpText>
            Switching post-quantum enforcement for HTTP clients will lock you
            out.
        </HelpText>
    {/if}
{/if}
