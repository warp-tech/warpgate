<script lang="ts">
    import { Alert, FormGroup, Input, Label } from '@sveltestrap/sveltestrap'
    import { api, type BootstrapThemeColor } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import GroupColorIcon from 'common/GroupColorIcon.svelte'
    import { link } from 'common/link'
    import { replace } from 'svelte-spa-router'
    import { VALID_CHOICES } from './common'

    let name = $state('')
    let description = $state('')
    let color = $state<BootstrapThemeColor | ''>('')
    let error: string | undefined = $state()

    async function save() {
        if (!name.trim()) {
            error = 'Name is required'
            return
        }

        error = undefined

        try {
            await api.createTargetGroup({
                targetGroupDataRequest: {
                    name: name.trim(),
                    description: description.trim() || undefined,
                    color: color || undefined,
                },
            })
            // Redirect to groups list
            replace('/manage/target-groups')
        } catch (e) {
            error = await stringifyError(e)
            throw e
        }
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>add a target group</h1>
    </div>

    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <form
        onsubmit={e => {
            e.preventDefault()
            save()
        }}
    >
        <FormGroup>
            <Label for="name">Name</Label>
            <Input id="name" bind:value={name} required />
        </FormGroup>

        <FormGroup>
            <Label for="description">Description</Label>
            <Input id="description" type="textarea" bind:value={description} />
        </FormGroup>

        <FormGroup>
            <Label for="color">Color</Label>
            <small class="form-text text-muted">
                Optional theme color for visual organization
            </small>
            <div class="color-picker">
                {#each VALID_CHOICES as value (value)}
                    <button
                        type="button"
                        class={[
                            'btn btn-secondary',
                            { active: color === value },
                        ]}
                        onclick={e => {
                            e.preventDefault()
                            color = value
                        }}
                        title={value || 'None'}
                    >
                        <GroupColorIcon color={value} />
                        <span>{value || 'None'}</span>
                    </button>
                {/each}
            </div>
        </FormGroup>

        <div class="d-flex gap-2 mt-5">
            <AsyncButton click={save} color="primary">Create</AsyncButton>
            <a
                class="btn btn-secondary"
                href="/manage/target-groups"
                {@attach link}
            >
                Cancel
            </a>
        </div>
    </form>
</div>

<style lang="scss">
    .color-picker {
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;

        > button {
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
    }
</style>
