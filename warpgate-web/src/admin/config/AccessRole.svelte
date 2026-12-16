<script lang="ts">
    import { Alert, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type Role,
        TagKind,
        type Target,
        type User,
    } from 'admin/lib/api'
    import ManagedObjectStatus from 'admin/lib/ManagedObjectStatus.svelte'
    import TagsEditor from 'admin/lib/TagsEditor.svelte'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type PaginatedResponse } from 'common/ItemList.svelte'
    import Loadable from 'common/Loadable.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import * as rx from 'rxjs'
    import { link, replace } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let role: Role | undefined = $state()
    setCurrentSidebarSubtitle(() => role?.name)
    const initPromise = init()

    async function init() {
        role = await api.getRole({ id: params.id })
        return role
    }

    function loadUsers(): rx.Observable<PaginatedResponse<User>> {
        return rx
            .from(
                api.getRoleUsers({
                    id: params.id,
                }),
            )
            .pipe(
                rx.map(targets => ({
                    items: targets,
                    offset: 0,
                    total: targets.length,
                })),
            )
    }

    function loadTargets(): rx.Observable<PaginatedResponse<Target>> {
        return rx
            .from(
                api.getRoleTargets({
                    id: params.id,
                }),
            )
            .pipe(
                rx.map(targets => ({
                    items: targets,
                    offset: 0,
                    total: targets.length,
                })),
            )
    }

    let tagsInvalid = $state(false)

    async function update() {
        if (!role) return
        try {
            role = await api.updateRole({
                id: params.id,
                roleDataRequest: role,
            })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function release() {
        role = await api.releaseRole({ id: params.id })
    }

    async function remove() {
        if (!role) return
        if (confirm(`Delete role ${role.name}?`)) {
            await api.deleteRole(role)
            replace('/manage/access-roles')
        }
    }
</script>

<div>
    <Loadable promise={initPromise} bind:value={role}>
        {#snippet children(role)}
            <div class="page-summary-bar">
                <div>
                    <h1>{role.name}</h1>
                    <div class="text-muted d-flex align-items-center gap-2">
                        role
                    </div>
                    <ManagedObjectStatus provider={role.provider} {release} />
                </div>
            </div>

            <fieldset disabled={!!role.provider}>
                <FormGroup floating label="Name">
                    <Input bind:value={role.name} />
                </FormGroup>

                <FormGroup floating label="Description">
                    <Input bind:value={role.description} />
                </FormGroup>

                <div class="mb-3">
                    <TagsEditor
                        kind={TagKind.Role}
                        bind:tags={role.tags}
                        bind:invalid={tagsInvalid}
                    />
                </div>

                <div class="mb-4">
                    <label class="d-flex align-items-center" for="isDefault">
                        <Input
                            id="isDefault"
                            type="switch"
                            bind:checked={role.isDefault}
                        />
                        <div>Automatically assign to all new users</div>
                    </label>
                </div>
            </fieldset>
        {/snippet}
    </Loadable>

    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <h4 class="mt-5">Assigned users</h4>

    <ItemList load={loadUsers}>
        {#snippet item(user)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/users/{user.id}"
                use:link
            >
                <div>
                    <strong class="me-auto">
                        {user.username}
                    </strong>
                    {#if user.description}
                        <small class="d-block text-muted"
                            >{user.description}</small
                        >
                    {/if}
                </div>
            </a>
        {/snippet}
        {#snippet empty()}
            <Alert color="info">This role has no users assigned to it</Alert>
        {/snippet}
    </ItemList>

    <h4 class="mt-4">Assigned targets</h4>

    <ItemList load={loadTargets}>
        {#snippet item(target)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/targets/{target.id}"
                use:link
            >
                <div class="me-auto">
                    <strong>
                        {target.name}
                    </strong>
                    {#if target.description}
                        <small class="d-block text-muted"
                            >{target.description}</small
                        >
                    {/if}
                </div>
            </a>
        {/snippet}
        {#snippet empty()}
            <Alert color="info">This role has no targets assigned to it</Alert>
        {/snippet}
    </ItemList>

    <StickyActionBar>
        {#snippet start()}
            <a
                href="/log/access-role/{params.id}"
                use:link
                class="btn btn-secondary"
            >
                Audit log
            </a>
        {/snippet}

        {#snippet children()}
            <AsyncButton
                color="primary"
                disabled={!$adminPermissions.accessRolesEdit ||
                    !!role?.provider ||
                    tagsInvalid}
                class="ms-auto"
                click={update}
            >
                Update
            </AsyncButton>

            <AsyncButton
                class="ms-2"
                disabled={!$adminPermissions.accessRolesDelete ||
                    !!role?.provider}
                color="danger"
                click={remove}
            >
                Remove
            </AsyncButton>
        {/snippet}
    </StickyActionBar>
</div>
