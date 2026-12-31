<script lang="ts">
    import { faPlus, faTrash } from '@fortawesome/free-solid-svg-icons'
    import { Button, Input } from '@sveltestrap/sveltestrap'
    import Fa from 'svelte-fa'

    interface Props {
        values: string[]
        label: string
        placeholder: string
        addLabel: string
        pattern?: string
    }

    let {
        values = $bindable(),
        label,
        placeholder,
        addLabel,
        pattern,
    }: Props = $props()
</script>

<div class="mt-3">
    <!-- svelte-ignore a11y_label_has_associated_control -->
    <label class="form-label">{label}</label>
    {#each values as value, index (index)}
        <div class="d-flex align-items-center mb-2 gap-2">
            <Input
                {placeholder}
                {pattern}
                maxlength={1024}
                {value}
                oninput={e => {
                    values[index] = e.currentTarget.value
                    values = [...values]
                }}
            />
            <Button
                type="button"
                color="link"
                size="sm"
                title="Remove"
                onclick={() => (values = values.filter((_, i) => i !== index))}
            >
                <Fa icon={faTrash} />
            </Button>
        </div>
    {/each}
    <Button
        type="button"
        class="d-flex align-items-center gap-2"
        color="secondary"
        size="sm"
        disabled={values.length >= 256}
        onclick={() => (values = [...values, ''])}
    >
        <Fa icon={faPlus} class="me-1" />
        <div>{addLabel}</div>
    </Button>
</div>
