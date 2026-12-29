<script lang="ts">
    import { Modal } from '@sveltestrap/sveltestrap'
    import type { ComponentProps, Snippet } from 'svelte'

    type Props = ComponentProps<Modal> & {
        // Called once the opening transition has finished
        onopen?: () => void
        children?: Snippet
    }

    let { onopen, children, ...rest }: Props = $props()
</script>

<!-- sveltestrap only reports opening through a component event -->
<!-- svelte-ignore event_directive_deprecated -->
<Modal {...rest} on:open={() => onopen?.()}> {@render children?.()} </Modal>
