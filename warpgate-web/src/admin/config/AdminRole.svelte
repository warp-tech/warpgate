<script lang="ts">
    import { Alert, FormGroup, Input, Tooltip } from '@sveltestrap/sveltestrap'
    import { type AdminRole, api, type Target, type User } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type PaginatedResponse } from 'common/ItemList.svelte'
    import Loadable from 'common/Loadable.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import * as rx from 'rxjs'
    import { link, replace } from 'svelte-spa-router'
    import {
        ADMIN_PERMISSIONS,
        type AdminPermissionDef,
        type AdminRolePermissionKey,
        adminPermissions,
    } from '../lib/store'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let role: AdminRole | undefined = $state()
    setCurrentSidebarSubtitle(() => role?.name)
    let disabled = $state(false)
    let allTargets: Target[] = $state([])
    let approvalTargetIds: string[] = $state([])
    const initPromise = init()

    async function init() {
        role = await api.getAdminRole({ id: params.id })
        disabled = role.builtin || !$adminPermissions.adminRolesManage
        const [targets, ids] = await Promise.all([
            api.getTargets(),
            api.getAdminRoleApprovalTargets({ id: params.id }),
        ])
        allTargets = targets.sort((a, b) => a.name.localeCompare(b.name))
        approvalTargetIds = ids
        return role
    }

    async function saveApprovalTargets() {
        error = null
        try {
            approvalTargetIds = await api.updateAdminRoleApprovalTargets({
                id: params.id,
                requestBody: [...approvalTargetIds].sort(),
            })
        } catch (err) {
            error = await stringifyError(err)
            throw err
        }
    }

    function loadUsers(): rx.Observable<PaginatedResponse<User>> {
        return rx.from(api.getAdminRoleUsers({ id: params.id })).pipe(
            rx.map(users => ({
                items: users,
                offset: 0,
                total: users.length,
            })),
        )
    }

    // build grouped permission list by category for rendering
    interface PermGroup {
        category: string
        perms: AdminPermissionDef[]
    }
    const permGroups: PermGroup[] = []

    const map: Record<string, AdminPermissionDef[]> = {}
    for (const p of ADMIN_PERMISSIONS) {
        const cat = p.category ?? 'Other'
        map[cat] ??= []
        map[cat].push(p)
    }
    for (const [cat, perms] of Object.entries(map)) {
        permGroups.push({ category: cat, perms })
    }

    // recursively enables a permission and all of its parent dependencies
    function enablePermissionDependenciesRecursive(
        obj: AdminRole,
        key: AdminRolePermissionKey,
    ) {
        obj[key] = true
        const def = ADMIN_PERMISSIONS.find(p => p.key === key)
        if (def?.deps) {
            for (const parent of def.deps) {
                enablePermissionDependenciesRecursive(obj, parent)
            }
        }
    }

    // recursively disables a permission and any children that depend on it
    function disablePermissionDependantsRecursive(
        obj: AdminRole,
        key: AdminRolePermissionKey,
    ) {
        obj[key] = false
        // find all permissions that list this key as a dependency
        for (const p of ADMIN_PERMISSIONS) {
            if (p.deps?.includes(key)) {
                disablePermissionDependantsRecursive(obj, p.key)
            }
        }
    }

    // fallback normalization used on save to guarantee consistency
    function normalizePermissions(obj: AdminRole) {
        // build dependency map from definitions (child -> parents)
        const deps = new Map<AdminRolePermissionKey, AdminRolePermissionKey[]>()
        for (const p of ADMIN_PERMISSIONS) {
            if (p.deps) {
                deps.set(p.key, p.deps)
            }
        }
        let changed = true
        while (changed) {
            changed = false
            for (const [child, parents] of deps.entries()) {
                // if child is granted, ensure all parents granted
                if (obj[child]) {
                    for (const parent of parents) {
                        if (!obj[parent]) {
                            obj[parent] = true
                            changed = true
                        }
                    }
                }
                // if any parent is revoked, child must be revoked as well
                if (obj[child] && parents.some(p => !obj[p])) {
                    obj[child] = false
                    changed = true
                }
            }
        }
    }

    async function update() {
        if (!role) return
        try {
            normalizePermissions(role)
            role = await api.updateAdminRole({
                id: params.id,
                adminRoleDataRequest: role,
            })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function remove() {
        if (!role) return
        if (confirm(`Delete admin role ${role.name}?`)) {
            await api.deleteAdminRole(role)
            replace('/manage/admin-roles')
        }
    }
</script>

<div class="container-max-md">
    <Loadable promise={initPromise} bind:value={role}>
        {#snippet children(role)}
            <div class="page-summary-bar">
                <div>
                    <h1>{role.name}</h1>
                    <div class="text-muted">admin role</div>
                </div>
            </div>

            <FormGroup floating label="Name">
                <Input bind:value={role.name} {disabled} />
            </FormGroup>

            <FormGroup floating label="Description">
                <Input bind:value={role.description} {disabled} />
            </FormGroup>

            <h4 class="mt-4">Permissions</h4>
            <div class="row g-3">
                {#each permGroups as { category, perms }}
                    <div class="col-6">
                        <h5 class="mt-3">{category}</h5>
                        {#each perms as { key, label, dangerous } (key)}
                            <label class="form-check">
                                <input
                                    class="form-check-input"
                                    type="checkbox"
                                    bind:checked={role[key]}
                                    {disabled}
                                    onchange={e => {
                                        const checked = (
                                            e.target as HTMLInputElement
                                        ).checked
                                        if (checked) {
                                            enablePermissionDependenciesRecursive(
                                                role,
                                                key,
                                            )
                                        } else {
                                            disablePermissionDependantsRecursive(
                                                role,
                                                key,
                                            )
                                        }
                                    }}
                                >
                                <span class="form-check-label">
                                    {label}
                                    {#if dangerous}
                                        <span
                                            id="warn-{key}"
                                            class="text-warning ms-1"
                                        >
                                            ⚠️
                                        </span>
                                        <Tooltip
                                            target="warn-{key}"
                                            animation
                                            delay="250"
                                        >
                                            {dangerous}
                                        </Tooltip>
                                    {/if}
                                </span>
                            </label>
                        {/each}
                    </div>
                {/each}
            </div>
            {#if role.approveSessions}
                <div class="mt-4">
                    <h5>Approval targets</h5>
                    <fieldset>
                        <legend class="fs-6">Scope</legend>
                        <label class="form-check">
                            <input
                                class="form-check-input"
                                type="radio"
                                name="approval-target-scope"
                                checked={role.approveSessionsLimitedToTargets ===
                                    false}
                                onchange={() =>
                                    (role.approveSessionsLimitedToTargets = false)}
                                {disabled}
                            >
                            <span class="form-check-label">All targets</span>
                        </label>
                        <label class="form-check">
                            <input
                                class="form-check-input"
                                type="radio"
                                name="approval-target-scope"
                                checked={role.approveSessionsLimitedToTargets ===
                                    true}
                                onchange={() =>
                                    (role.approveSessionsLimitedToTargets = true)}
                                {disabled}
                            >
                            <span class="form-check-label"
                                >Selected targets</span
                            >
                        </label>
                    </fieldset>
                    <p class="text-muted" id="approval-targets-help">
                        Update saves the scope mode and role permissions.
                        Switching modes keeps the saved target selection.
                    </p>
                    {#if role.approveSessionsLimitedToTargets}
                        <p class="text-muted">
                            Save approval targets saves only the selection
                            below. An empty selection allows approval of no
                            targets in Selected targets mode.
                        </p>
                        <FormGroup>
                            <label for="approval-targets">Targets</label>
                            <select
                                id="approval-targets"
                                class="form-control"
                                multiple
                                aria-describedby="approval-targets-help"
                                bind:value={approvalTargetIds}
                                {disabled}
                            >
                                {#each allTargets as target (target.id)}
                                    <option value={target.id}>
                                        {target.name}
                                    </option>
                                {/each}
                            </select>
                        </FormGroup>
                        <AsyncButton
                            color="primary"
                            {disabled}
                            click={saveApprovalTargets}
                        >
                            Save approval targets
                        </AsyncButton>
                    {/if}
                </div>
            {/if}
            {#if error}
                <Alert color="danger">{error}</Alert>
            {/if}

            <div class="d-flex mt-3">
                <a
                    href="/log/admin-role/{params.id}"
                    use:link
                    class="btn btn-secondary"
                >
                    Audit log
                </a>

                <AsyncButton
                    color="primary"
                    {disabled}
                    class="ms-auto"
                    click={update}
                >
                    Update
                </AsyncButton>

                <AsyncButton
                    class="ms-2"
                    {disabled}
                    color="danger"
                    click={remove}
                >
                    Remove
                </AsyncButton>
            </div>

            <h4 class="mt-4">Assigned users</h4>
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
                    <Alert color="info">
                        This admin role has no users assigned to it
                    </Alert>
                {/snippet}
            </ItemList>
        {/snippet}
    </Loadable>
</div>
