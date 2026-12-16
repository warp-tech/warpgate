<script lang="ts">
    import { faCircle, faXmark } from '@fortawesome/free-solid-svg-icons'
    import Fa from 'svelte-fa'
    import type { GroupOption } from './TagFilter.svelte'
    import { tagHueClass } from './tagColors'
    import { compareTags, tagKeyOf, tagValueOf } from './tags'

    interface Props {
        filters: string[]
        groups?: GroupOption[]
        groupFilters?: string[]
    }

    let {
        filters = $bindable(),
        groups = [],
        groupFilters = $bindable([]),
    }: Props = $props()

    let selectedGroups = $derived(
        groups.filter(g => groupFilters.includes(g.id)),
    )

    // Same order as the tags on an object
    let ordered = $derived(
        [...filters].sort((a, b) =>
            compareTags(
                [tagKeyOf(a), tagValueOf(a)],
                [tagKeyOf(b), tagValueOf(b)],
            ),
        ),
    )
</script>

{#if filters.length || selectedGroups.length}
    <div class="d-flex flex-wrap align-items-center gap-2 mb-2">
        {#each selectedGroups as group (group.id)}
            <span
                class="badge d-flex align-items-center gap-2 tag-filter-badge tag-hue-neutral"
            >
                <Fa
                    icon={faCircle}
                    class={group.color
                        ? `text-${group.color.toLowerCase()}`
                        : 'text-secondary'}
                />
                group: {group.name}
                <button
                    type="button"
                    class="btn-close-inline"
                    aria-label="Remove filter group: {group.name}"
                    onclick={() => {
                        groupFilters = groupFilters.filter(g => g !== group.id)
                    }}
                >
                    <Fa icon={faXmark} />
                </button>
            </span>
        {/each}
        {#each ordered as text (text)}
            <span
                class="badge d-flex align-items-center gap-2 tag-filter-badge {tagHueClass(
                    tagKeyOf(text),
                    tagValueOf(text),
                )}"
            >
                {text}
                <button
                    type="button"
                    class="btn-close-inline"
                    aria-label="Remove filter {text}"
                    onclick={() => {
                        filters = filters.filter(f => f !== text)
                    }}
                >
                    <Fa icon={faXmark} />
                </button>
            </span>
        {/each}
        <button
            type="button"
            class="btn btn-link btn-sm p-0"
            onclick={() => {
                filters = []
                groupFilters = []
            }}
        >
            Clear all
        </button>
    </div>
{/if}

<style lang="scss">
    .tag-filter-badge {
        font-weight: 400;
        color: var(--tag-fg);
        background-color: var(--tag-bg);
        box-shadow: inset 0 0 0 1px var(--tag-border);
    }

    .btn-close-inline {
        background: none;
        border: 0;
        padding: 0;
        color: inherit;
    }
</style>
