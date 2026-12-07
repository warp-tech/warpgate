<script lang="ts">
    import {
        api,
        type ConnectionSecurity,
        PostQuantumTargetProtocol,
        Protocol,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import { TARGET_KIND_LABELS } from 'common/targetKinds'
    import { untrack } from 'svelte'
    import { link } from 'svelte-spa-router'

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

    const PROTOCOLS: Protocol[] = [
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

    function withProtocol<P extends Protocol>(
        protocols: P[],
        protocol: P,
        included: boolean,
    ): P[] {
        const others = protocols.filter(p => p !== protocol)
        return included ? [...others, protocol] : others
    }
</script>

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
            {@const label = TARGET_KIND_LABELS[protocol]}
            {@const target = targetProtocol(protocol)}
            {@const lockOut = protocol === Protocol.Http && httpClientsLockOut}
            <tr>
                <th scope="row" class="fw-normal pe-5">{label}</th>
                <td class="pe-5">
                    <div class="form-check form-switch mb-0">
                        <input
                            type="checkbox"
                            class="form-check-input"
                            aria-label="Require post-quantum key exchange from {label} clients"
                            checked={clients.includes(protocol)}
                            disabled={lockOut}
                            onchange={e => {
                                clients = withProtocol(
                                    clients,
                                    protocol,
                                    e.currentTarget.checked,
                                )
                            }}
                        >
                    </div>
                </td>
                <td>
                    {#if target}
                        <div class="form-check form-switch mb-0">
                            <input
                                type="checkbox"
                                class="form-check-input"
                                aria-label="Require post-quantum key exchange to {label} targets"
                                checked={targets.includes(target)}
                                onchange={e => {
                                    targets = withProtocol(
                                        targets,
                                        target,
                                        e.currentTarget.checked,
                                    )
                                }}
                            >
                        </div>
                    {/if}
                </td>
            </tr>
        {/each}
    </tbody>
</table>

<HelpText>
    When enabled, connections without post-quantum key exchange support are
    refused. VNC targets do not support PQ crypto. Connections that are already
    open stay open.
</HelpText>
{#if clients.includes(Protocol.Ssh) && !sshPostQuantumHostKey}
    <HelpText>
        SSH clients are not offered the post-quantum host key, so they still
        verify Warpgate by a classical signature. It is switched on under
        <a href="/config/parameters/ssh" use:link>SSH</a>
        &gt; Host keys.
    </HelpText>
{/if}
{#if connectionLoaded}
    <HelpText>
        {#if connection}
            This connection:
            <span
                class:text-success={connection.postQuantum}
                class:text-danger={!connection.postQuantum}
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
