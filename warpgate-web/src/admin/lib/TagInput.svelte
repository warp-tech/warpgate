<script lang="ts">
    interface Props {
        value: string
        suggestions: string[]
        placeholder?: string
        invalid?: boolean
        autofocus?: boolean
        class?: string
        onchange?: () => void
    }

    let {
        value = $bindable(),
        suggestions,
        placeholder = '',
        invalid = false,
        autofocus = false,
        class: className = '',
        onchange,
    }: Props = $props()

    const id = $props.id()
    const listId = `tag-suggestions-${id}`
    let open = $state(false)
    let active = $state(-1)
    // Until the user types, offer everything, even when a value is set
    let typed = $state(false)

    let matches = $derived.by(() => {
        if (!typed) {
            return suggestions
        }
        const needle = value.trim().toLowerCase()
        const found = suggestions.filter(s => s.toLowerCase().includes(needle))
        // nothing left to offer once the text is the only suggestion
        return found.length === 1 && found[0] === value.trim() ? [] : found
    })
    let shown = $derived(open && matches.length > 0)

    function pick(text: string) {
        value = text
        typed = false
        open = false
        active = -1
        onchange?.()
    }

    function onkeydown(e: KeyboardEvent) {
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            if (!matches.length) {
                return
            }
            e.preventDefault()
            open = true
            const step = e.key === 'ArrowDown' ? 1 : -1
            active = (active + step + matches.length) % matches.length
        } else if (e.key === 'Enter' && shown && active >= 0) {
            e.preventDefault()
            pick(matches[active] ?? value)
        } else if (e.key === 'Escape' && shown) {
            e.preventDefault()
            e.stopPropagation()
            open = false
        }
    }
</script>

<div class="position-relative {className}">
    <!-- svelte-ignore a11y_autofocus -->
    <input
        class="form-control"
        class:is-invalid={invalid}
        {placeholder}
        {value}
        {autofocus}
        autocomplete="off"
        role="combobox"
        aria-expanded={shown}
        aria-controls={listId}
        aria-autocomplete="list"
        onfocus={() => {
            typed = false
            open = true
        }}
        onblur={() => {
            open = false
            active = -1
        }}
        oninput={e => {
            value = e.currentTarget.value
            typed = true
            open = true
            active = -1
            onchange?.()
        }}
        {onkeydown}
    >
    <ul id={listId} class="dropdown-menu w-100 suggestions" class:show={shown}>
        {#each matches as match, i (match)}
            <li>
                <button
                    type="button"
                    tabindex="-1"
                    class="dropdown-item"
                    class:active={i === active}
                    onmousedown={e => e.preventDefault()}
                    onclick={() => pick(match)}
                >
                    {match}
                </button>
            </li>
        {/each}
    </ul>
</div>

<style lang="scss">
    .suggestions {
        max-height: 12rem;
        overflow-y: auto;
    }
</style>
