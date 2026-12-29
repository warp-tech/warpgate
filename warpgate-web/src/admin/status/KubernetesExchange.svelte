<script lang="ts">
    import { Badge } from '@sveltestrap/sveltestrap'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import { stringifyError } from 'common/errors'
    import type { Exchange, ExchangeBodies } from './kubernetesRecording'

    interface Props {
        exchange: Exchange
    }

    let { exchange }: Props = $props()

    let bodies: ExchangeBodies | null = $state(null)
    let error: string | null = $state(null)

    // Bodies are fetched on first open. A failed fetch is retried on the next open
    async function load(event: Event) {
        if (bodies || !(event.currentTarget as HTMLDetailsElement).open) {
            return
        }
        error = null
        try {
            bodies = await exchange.bodies()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function isSuccessStatus(status: number) {
        return status >= 200 && status < 300
    }
</script>

<div class="item">
    <div class="d-flex align-items-center gap-2">
        {#if exchange.status}
            <Badge
                color={isSuccessStatus(exchange.status) ? 'success' : 'danger'}
            >
                {exchange.status}
            </Badge>
        {/if}
        <Badge color={exchange.method === 'GET' ? 'success' : 'warning'}>
            {exchange.method}
        </Badge>
        <code>{exchange.path}</code>
        <div class="text-muted ms-auto">
            {exchange.timestamp.toLocaleString()}
        </div>
    </div>

    <details class="contents" ontoggle={load}>
        <summary>Bodies</summary>
        {#if error}
            <div class="text-danger">{error}</div>
        {:else if !bodies}
            <DelayedSpinner />
        {:else}
            {#if bodies.request}
                <div>Request ({bodies.request.kind})</div>
                <pre>{JSON.stringify(bodies.request, undefined, 2)}</pre>
            {/if}
            {#if bodies.response}
                <div>Response ({bodies.response.kind})</div>
                {#if bodies.response.kind === 'Table'}
                    <table class="table">
                        <thead>
                            <tr>
                                {#each bodies.response
                                    .columnDefinitions as colDef (colDef)}
                                    <th>{colDef.name}</th>
                                {/each}
                            </tr>
                        </thead>
                        <tbody>
                            {#each bodies.response.rows as row (row)}
                                <tr>
                                    {#each row.cells as cell}
                                        <td>{cell}</td>
                                    {/each}
                                </tr>
                            {/each}
                        </tbody>
                    </table>
                {:else if bodies.response.kind?.endsWith('List')}
                    {#if bodies.response.items?.length === 0}
                        <div class="text-muted">No items</div>
                    {:else}
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>Name</th>
                                    <th>Namespace</th>
                                    <th></th>
                                </tr>
                            </thead>
                            <tbody>
                                {#each bodies.response.items as row (row)}
                                    <tr>
                                        <td>{row.metadata.name}</td>
                                        <td>{row.metadata.namespace}</td>
                                        <td>
                                            <details>
                                                <summary>Full entry</summary>
                                                <pre
                                                >{JSON.stringify(row, undefined, 2)}</pre>
                                            </details>
                                        </td>
                                    </tr>
                                {/each}
                            </tbody>
                        </table>
                    {/if}
                {:else}
                    <pre>{JSON.stringify(bodies.response, undefined, 2)}</pre>
                {/if}
            {/if}
            {#if !bodies.request && !bodies.response}
                <div class="text-muted">No body</div>
            {/if}
        {/if}
    </details>
</div>

<style lang="scss">
    .item .contents {
        margin-left: 7rem;
        margin-bottom: 1rem;
    }
</style>
