<script lang="ts">
    import { faPlus, faTrash } from '@fortawesome/free-solid-svg-icons'
    import { Button } from '@sveltestrap/sveltestrap'
    import type { TagKeyIndex, TagKind } from 'admin/lib/api'
    import { onMount } from 'svelte'
    import Fa from 'svelte-fa'
    import TagBadges from './TagBadges.svelte'
    import TagInput from './TagInput.svelte'
    import { tagHueClass } from './tagColors'
    import { loadTagIndex, tagValuesOf } from './tagIndex'
    import { sortedTags, type Tags, tagRowErrors } from './tags'

    interface Props {
        kind: TagKind
        tags: Tags | null | undefined
        invalid?: boolean
    }

    let {
        kind,
        tags = $bindable(),
        invalid = $bindable(false),
    }: Props = $props()

    let tagIndex: TagKeyIndex[] = $state([])

    onMount(async () => {
        tagIndex = await loadTagIndex(kind)
    })

    // Rows are kept apart from `tags` so that blank and duplicate keys can
    // exist while the user is typing.
    let rows = $state(sortedTags(tags))
    let errors = $derived(tagRowErrors(rows))
    let expanded = $state(false)
    // Errors block saving, so they are never left hidden
    let shown = $derived(expanded || errors.some(Boolean))

    $effect(() => {
        invalid = errors.some(Boolean)
    })

    function sync() {
        tags = Object.fromEntries(
            rows
                .filter(([key]) => key.trim())
                .map(([key, value]) => [key.trim(), value.trim()]),
        )
    }

    function addTag() {
        rows = [...rows, ['', '']]
    }

    function removeTag(index: number) {
        rows = rows.filter((_, i) => i !== index)
        sync()
    }
</script>

<div>
    <div class="d-flex align-items-center gap-3" class:mb-2={shown}>
        <!-- svelte-ignore a11y_label_has_associated_control -->
        <label class="form-label mb-0">Tags</label>
        <div class="tag-summary flex-grow-1">
            {#if shown}
                <!-- the rows below are the editor -->
            {:else if Object.keys(tags ?? {}).length}
                <TagBadges {tags} />
            {:else}
                <span class="text-muted">No tags</span>
            {/if}
        </div>
        <Button
            color="link"
            size="sm"
            class="p-0 text-nowrap"
            aria-expanded={shown}
            disabled={shown && errors.some(Boolean)}
            onclick={() => (expanded = !shown)}
        >
            {shown
                ? 'Hide'
                : rows.some(([key]) => key.trim())
                  ? 'Edit tags'
                  : 'Add tags'}
        </Button>
    </div>
    {#if shown}
        {#each rows as row, index (index)}
            <div class="mb-2">
                <div class="d-flex align-items-center gap-2">
                    <span
                        class="tag-swatch {tagHueClass(
                            row[0].trim(),
                            row[1].trim(),
                        )}"
                        class:invisible={!row[0].trim()}
                    ></span>
                    <TagInput
                        class="flex-grow-1"
                        placeholder="key"
                        invalid={!!errors[index]}
                        suggestions={tagIndex.map(e => e.key)}
                        bind:value={row[0]}
                        onchange={sync}
                    />
                    <TagInput
                        class="flex-grow-1"
                        placeholder="value (optional)"
                        invalid={!!errors[index]}
                        suggestions={tagValuesOf(tagIndex, row[0])}
                        bind:value={row[1]}
                        onchange={sync}
                    />
                    <Button
                        color="link"
                        size="sm"
                        on:click={() => removeTag(index)}
                    >
                        <Fa icon={faTrash} />
                    </Button>
                </div>
                {#if errors[index]}
                    <div class="invalid-feedback d-block">{errors[index]}</div>
                {/if}
            </div>
        {/each}
        <Button
            class="d-flex align-items-center gap-2"
            color="secondary"
            size="sm"
            on:click={addTag}
        >
            <Fa icon={faPlus} class="me-1" />
            <div>Add tag</div>
        </Button>
        <small class="form-text text-muted d-block mt-2">
            Labels for finding and filtering objects, such as env / prod. They
            do not affect access. Keys and values use letters, digits, "-", "_"
            and "." (up to 63 characters). A key may have a DNS-style prefix,
            like example.com/team.
        </small>
    {/if}
</div>

<style lang="scss">
    .tag-summary {
        min-width: 0;
    }

    .tag-swatch {
        flex: none;
        width: 0.75rem;
        height: 0.75rem;
        background-color: var(--tag-swatch);
        border-radius: 50%;
    }
</style>
