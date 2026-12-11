<script lang="ts">
    /**
     * Says that GitOps manages an object, and lets an administrator take it back.
     *
     * Upstream builds this on sveltestrap's Dropdown, which this fork removed, so it is
     * built on ui/Menu.
     */
    import type { Provider } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import { stringifyError } from 'common/errors'
    import Menu from 'ui/Menu.svelte'

    interface Props {
        provider?: Provider
        class?: string
        /** Release and reloads object in parent view */
        release: () => Promise<unknown>
    }

    let { provider, class: className = '', release }: Props = $props()

    let error: string | undefined = $state()

    async function confirmRelease() {
        if (
            !confirm(
                'Release this object to make it editable? If the GitOps source still contains it, future syncs will fail until it is removed or marked with `adopt_existing` in GitOps.',
            )
        ) {
            return
        }
        error = undefined
        try {
            await release()
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

{#if provider}
    <Menu
        class={className}
        label="Managed by {provider.label}"
        triggerLabel="Managed by {provider.label}"
        triggerIcon="chevron"
        align="start"
        groups={[
            {
                items: [
                    {
                        id: 'release',
                        label: 'Release',
                        disabled: !$adminPermissions.gitopsManage,
                        onselect: confirmRelease,
                    },
                ],
            },
        ]}
    />
{/if}
{#if error}
    <div class="text-danger small">{error}</div>
{/if}
