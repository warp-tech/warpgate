<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import type { Snippet } from 'svelte'
    import { type AdminPermissionKey, adminPermissions } from './store'

    interface Props {
        perm: AdminPermissionKey
        // Shown in place of the children when the permission is missing
        message: string | undefined
        children?: Snippet
    }

    let { perm, message, children }: Props = $props()
</script>

{#if $adminPermissions[perm]}
    {@render children?.()}
{:else}
    {#if message}
        <Alert color="warning">
            {message}
        </Alert>
    {/if}
{/if}
