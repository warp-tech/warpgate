<script lang="ts">
    import { Alert, Form, FormGroup } from '@sveltestrap/sveltestrap'
    import { api, TagKind } from 'admin/lib/api'
    import TagsEditor from 'admin/lib/TagsEditor.svelte'
    import type { Tags } from 'admin/lib/tags'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { replace } from 'svelte-spa-router'

    let error: string | null = $state(null)
    let name = $state('')
    let tags: Tags | undefined = $state()
    let tagsInvalid = $state(false)

    async function create() {
        try {
            const role = await api.createRole({
                roleDataRequest: {
                    name,
                    isDefault: false,
                    tags,
                },
            })
            replace(`/manage/access-roles/${role.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<div>
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <div class="page-summary-bar">
        <h1>add a role</h1>
    </div>

    <div>
        <Form>
            <FormGroup floating label="Name">
                <!-- svelte-ignore a11y_autofocus -->
                <input
                    class="form-control"
                    bind:value={name}
                    required
                    autofocus
                >
            </FormGroup>

            <div class="mb-3">
                <TagsEditor
                    kind={TagKind.Role}
                    bind:tags
                    bind:invalid={tagsInvalid}
                />
            </div>

            <AsyncButton color="primary" click={create} disabled={tagsInvalid}>
                Create role
            </AsyncButton>
        </Form>
    </div>
</div>
