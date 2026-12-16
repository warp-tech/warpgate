<script lang="ts">
    import { Alert, Form, FormGroup } from '@sveltestrap/sveltestrap'
    import { api, TagKind } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import TagsEditor from 'admin/lib/TagsEditor.svelte'
    import type { Tags } from 'admin/lib/tags'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { replace } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'

    let error: string | null = $state(null)
    let username = $state('')
    let tags: Tags | undefined = $state()
    let tagsInvalid = $state(false)

    async function create() {
        try {
            const user = await api.createUser({
                createUserRequest: {
                    username,
                    tags,
                },
            })
            replace(`/manage/users/${user.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<PermissionGate
    perm="usersCreate"
    message="You have no permission to create users."
>
    <div>
        {#if error}
            <Alert color="danger">{error}</Alert>
        {/if}

        <div class="page-summary-bar">
            <h1>add a user</h1>
        </div>

        <OnboardingHint>
            Add a second, non-admin user that can only access targets you have
            defined and not this admin interface
        </OnboardingHint>

        <div>
            <Form>
                <FormGroup floating label="Username">
                    <input class="form-control" required bind:value={username}>
                </FormGroup>

                <div class="mb-3">
                    <TagsEditor
                        kind={TagKind.User}
                        bind:tags
                        bind:invalid={tagsInvalid}
                    />
                </div>

                <AsyncButton
                    color="primary"
                    click={create}
                    disabled={!$adminPermissions.usersCreate || tagsInvalid}
                >
                    Create user
                </AsyncButton>
            </Form>
        </div>
    </div>
</PermissionGate>
