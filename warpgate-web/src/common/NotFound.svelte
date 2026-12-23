<script lang="ts">
    /** An address with no page behind it, which used to draw nothing at all. */
    import { link } from 'svelte-spa-router'
    import EmptyState from 'ui/EmptyState.svelte'
</script>

<EmptyState
    title="There is no page at this address"
    hint="It may have moved, or the link may be mistyped."
/>
<p><a href="/" use:link>Go to the start page</a></p>

<style>
    p {
        margin: 0;
        text-align: center;
    }
</style>
