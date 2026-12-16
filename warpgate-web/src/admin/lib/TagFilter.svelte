<script module lang="ts">
    export interface GroupOption {
        id: string
        name: string
        color?: string
        count: number
    }
</script>

<script lang="ts">
    import { faCircle, faFilter } from '@fortawesome/free-solid-svg-icons'
    import {
        Dropdown,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'
    import type { TagKeyIndex, TagKind } from 'admin/lib/api'
    import Fa from 'svelte-fa'
    import { tagHueClass, tagKeyHueClass } from './tagColors'
    import {
        compareIndexKeys,
        compareText,
        tagKeyOf,
        tagText,
        tagValueOf,
    } from './tags'

    interface Props {
        // Where the tags to offer come from: the index of this kind of
        // object on the server, or a list that is already at hand
        kind?: TagKind
        index?: TagKeyIndex[]
        filters: string[]
        // Groups to offer next to the tags; a group matches any of the
        // selected ones
        groups?: GroupOption[]
        groupFilters?: string[]
    }

    const VALUE_LIMIT = 8

    let {
        kind,
        index: given,
        filters = $bindable(),
        groups: groupOptions = [],
        groupFilters = $bindable([]),
    }: Props = $props()

    let isOpen = $state(false)
    let fetched: TagKeyIndex[] = $state([])
    let fetchedOnce = $state(false)
    let index = $derived(given ?? fetched)
    let loaded = $derived(given !== undefined || fetchedOnce)
    let count = $derived(filters.length + groupFilters.length)
    let search = $state('')
    let expanded: string[] = $state([])

    let sortedIndex = $derived(
        [...index].sort(compareIndexKeys).map(entry => ({
            ...entry,
            values: [...entry.values].sort((a, b) =>
                compareText(a.value, b.value),
            ),
        })),
    )
    let needle = $derived(search.trim().toLowerCase())
    let shownGroups = $derived(
        groupOptions.filter(g => g.name.toLowerCase().includes(needle)),
    )
    // A key that matches the search keeps all its values
    let groups = $derived(
        sortedIndex.flatMap(entry => {
            const keyHit = entry.key.toLowerCase().includes(needle)
            const values = keyHit
                ? entry.values
                : entry.values.filter(v =>
                      v.value.toLowerCase().includes(needle),
                  )
            return keyHit || values.length
                ? [{ ...entry, values, bare: !entry.values.length }]
                : []
        }),
    )

    $effect(() => {
        if (isOpen && kind && given === undefined) {
            // Kept apart so that a list that has its own tags does not carry
            // the client of the admin API
            import('./tagIndex').then(async ({ loadTagIndex }) => {
                fetched = await loadTagIndex(kind)
                fetchedOnce = true
            })
        }
    })

    function toggle(text: string) {
        filters = filters.includes(text)
            ? filters.filter(f => f !== text)
            : [...filters, text]
    }

    function toggleGroup(id: string) {
        groupFilters = groupFilters.includes(id)
            ? groupFilters.filter(g => g !== id)
            : [...groupFilters, id]
    }

    function toggleExpanded(key: string) {
        expanded = expanded.includes(key)
            ? expanded.filter(k => k !== key)
            : [...expanded, key]
    }
</script>

{#snippet chip(text: string, label: string, count: number)}
    <button
        type="button"
        class="tag-chip {tagHueClass(tagKeyOf(text), tagValueOf(text))}"
        class:active={filters.includes(text)}
        aria-pressed={filters.includes(text)}
        title={text}
        onclick={() => toggle(text)}
    >
        <span class="tag-chip-label">{label}</span>
        <span class="tag-chip-count">{count}</span>
    </button>
{/snippet}

<Dropdown bind:isOpen class="ms-2 align-self-stretch">
    <DropdownToggle
        outline={!count}
        color="secondary"
        class="h-100 position-relative"
        title="Filter by tag"
        aria-label={count ? `Tag filters (${count} active)` : 'Filter by tag'}
    >
        <Fa icon={faFilter} fw />
        {#if count}
            <span
                class="position-absolute top-0 start-100 translate-middle badge rounded-pill bg-primary tag-filter-count"
            >
                {count}
            </span>
        {/if}
    </DropdownToggle>
    <DropdownMenu end class="p-3 tag-filter-panel">
        <!-- svelte-ignore a11y_autofocus -->
        <input
            class="form-control mb-2"
            type="search"
            placeholder="Search tags..."
            autocomplete="off"
            autofocus
            bind:value={search}
        >
        <div class="d-flex align-items-center mb-2 small text-muted">
            <span>
                Values of one tag match any of them, different tags must all
                match.
                {#if groupOptions.length}
                    Groups match any of them, together with the tags.
                {/if}
            </span>
            {#if count}
                <button
                    type="button"
                    class="btn btn-link btn-sm p-0 ms-auto text-nowrap"
                    onclick={() => {
                        filters = []
                        groupFilters = []
                    }}
                >
                    Clear all
                </button>
            {/if}
        </div>
        <div class="tag-groups">
            {#if shownGroups.length}
                <div class="mb-3">
                    <div class="fw-bold mb-1">Groups</div>
                    <div class="d-flex flex-wrap gap-1">
                        {#each shownGroups as group (group.id)}
                            <button
                                type="button"
                                class="tag-chip tag-hue-neutral"
                                class:active={groupFilters.includes(group.id)}
                                aria-pressed={groupFilters.includes(group.id)}
                                title={group.name}
                                onclick={() => toggleGroup(group.id)}
                            >
                                <Fa
                                    icon={faCircle}
                                    class={group.color
                                        ? `text-${group.color.toLowerCase()}`
                                        : 'text-secondary'}
                                />
                                <span class="tag-chip-label">{group.name}</span>
                                <span class="tag-chip-count"
                                    >{group.count}</span
                                >
                            </button>
                        {/each}
                    </div>
                </div>
            {/if}
            {#each groups as group (group.key)}
                <div class="mb-3">
                    {#if group.bare}
                        {@render chip(group.key, group.key, group.count)}
                    {:else}
                        {@const limited =
                            !needle &&
                            !expanded.includes(group.key) &&
                            group.values.length > VALUE_LIMIT}
                        {@const shown = limited
                            ? group.values.slice(0, VALUE_LIMIT)
                            : group.values}
                        <div
                            class="fw-bold mb-1 text-truncate"
                            title={group.key}
                        >
                            <span
                                class="tag-dot {tagKeyHueClass(group.key)}"
                            ></span>
                            {group.key}
                        </div>
                        <div class="d-flex flex-wrap gap-1">
                            {@render chip(group.key, 'any value', group.count)}
                            {#each shown as value (value.value)}
                                {@render chip(
                                    tagText(group.key, value.value),
                                    value.value,
                                    value.count,
                                )}
                            {/each}
                        </div>
                        {#if limited}
                            <button
                                type="button"
                                class="btn btn-link btn-sm p-0 mt-1"
                                onclick={() => toggleExpanded(group.key)}
                            >
                                show {group.values.length - VALUE_LIMIT} more
                            </button>
                        {:else if !needle && expanded.includes(group.key)}
                            <button
                                type="button"
                                class="btn btn-link btn-sm p-0 mt-1"
                                onclick={() => toggleExpanded(group.key)}
                            >
                                show less
                            </button>
                        {/if}
                    {/if}
                </div>
            {:else}
                {#if loaded && !shownGroups.length}
                    <div class="text-muted">
                        {needle ? 'No matching tags' : 'No tags yet'}
                    </div>
                {/if}
            {/each}
        </div>
    </DropdownMenu>
</Dropdown>

<style lang="scss">
    .tag-filter-count {
        padding: 0.25em 0.5em;
        font-size: 0.65rem;
        line-height: 1;
    }

    :global(.tag-filter-panel) {
        width: 24rem;
        max-width: 90vw;
    }

    .tag-groups {
        max-height: 50vh;
        overflow-y: auto;
    }

    .tag-chip {
        display: inline-flex;
        align-items: center;
        gap: 0.4rem;
        max-width: 100%;
        padding: 0.1rem 0.6rem;
        font-size: 0.85rem;
        color: var(--tag-fg);
        background: transparent;
        border: 1px solid var(--tag-border);
        border-radius: 1rem;

        &:hover {
            background: var(--tag-bg);
        }

        &.active {
            background: var(--tag-bg);
            border-color: var(--tag-fg);
        }
    }

    .tag-dot {
        display: inline-block;
        width: 0.6rem;
        height: 0.6rem;
        margin-right: 0.3rem;
        background-color: var(--tag-swatch);
        border-radius: 50%;
    }

    .tag-chip-label {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
    }

    .tag-chip-count {
        opacity: 0.7;
    }
</style>
