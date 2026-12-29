<script lang="ts">
    import { faChevronRight } from '@fortawesome/free-solid-svg-icons'
    import type { Snippet } from 'svelte'
    import Fa from 'svelte-fa'

    interface Props {
        id: string
        title: string
        bodyTitle?: string
        class?: string
        hideHeading?: boolean
        collapsible?: boolean
        /** Initial state of a collapsible section */
        collapsed?: boolean
        children?: Snippet
    }

    const props: Props = $props()

    // svelte-ignore state_referenced_locally -- only the initial state
    let collapsed = $state(!!props.collapsible && !!props.collapsed)
</script>

<section
    data-section={props.id}
    data-section-title={props.title}
    class="sectioned-form-section {props.class ?? ''}"
    id={`${props.id}-heading`}
>
    {#if props.collapsible}
        <h4>
            <button
                type="button"
                class="d-flex align-items-center gap-2 p-0 border-0 bg-transparent text-reset"
                aria-expanded={!collapsed}
                onclick={() => (collapsed = !collapsed)}
            >
                <Fa
                    fw
                    icon={faChevronRight}
                    rotate={collapsed ? 0 : 90}
                    size="xs"
                />
                {props.bodyTitle ?? props.title}
            </button>
        </h4>
    {:else if !props.hideHeading}
        <h4>{props.bodyTitle ?? props.title}</h4>
    {/if}
    {#if !collapsed}
        {@render props.children?.()}
    {/if}
</section>

<style>
    .sectioned-form-section {
        margin: 0 0 3rem;
    }

    .sectioned-form-section:last-child {
        border-bottom: none;
    }

    .sectioned-form-section h4 {
        margin-top: 0;
        margin-bottom: 1rem;
    }

    .sectioned-form-section h4 button {
        font: inherit;
    }
</style>
