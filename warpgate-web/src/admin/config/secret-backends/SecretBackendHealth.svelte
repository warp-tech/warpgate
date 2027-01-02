<script lang="ts">
    import {
        api,
        type CheckHealthResponse,
        type SecretBackend,
    } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'

    interface Props {
        backend: SecretBackend
    }

    let { backend }: Props = $props()

    let health = $state<CheckHealthResponse>()

    async function check(id: string): Promise<CheckHealthResponse> {
        try {
            return await api.checkSecretBackendHealth({ id })
        } catch (e) {
            return { error: await stringifyError(e) }
        }
    }

    // Saving replaces `backend` and triggers a new check
    $effect(() => {
        const { id } = backend
        let current = true
        health = undefined
        check(id).then(result => {
            if (current) {
                health = result
            }
        })
        return () => {
            current = false
        }
    })
</script>

{#if !health}
    <small class="d-block text-muted">Checking…</small>
{:else if health.error}
    <small class="d-block text-danger">Unhealthy: {health.error}</small>
{:else if health.warning}
    <small class="d-block text-warning">{health.warning}</small>
{:else}
    <small class="d-block text-success">Healthy</small>
{/if}
