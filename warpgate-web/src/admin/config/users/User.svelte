<script lang="ts">
    import {
        faCaretDown,
        faLink,
        faUnlink,
        faWrench,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Button,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
        FormGroup,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
        ModalHeader,
        Tooltip,
    } from '@sveltestrap/sveltestrap'
    import {
        adminAccessWarning,
        confirmWithWarning,
    } from 'admin/lib/adminAccess'
    import {
        type AdminRole,
        api,
        type Role,
        type User,
        type UserRoleAssignmentResponse,
    } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import SectionedForm from 'admin/lib/SectionedForm.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { toLocalISO } from 'common/helpers'
    import Loadable from 'common/Loadable.svelte'
    import { link } from 'common/link'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import PageSummaryBar from 'common/PageSummaryBar.svelte'
    import RateLimitInput from 'common/RateLimitInput.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import { formatDistanceToNow } from 'date-fns'
    import { serverInfo } from 'gateway/lib/store'
    import { onDestroy, onMount } from 'svelte'
    import Fa from 'svelte-fa'
    import { replace } from 'svelte-spa-router'
    import AdminRolePermissionsBadge from '../AdminRolePermissionsBadge.svelte'
    import AllowedIpRangesEditor from './AllowedIpRangesEditor.svelte'
    import CredentialEditor from './CredentialEditor.svelte'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let user: User | undefined = $state()
    setCurrentSidebarSubtitle(() => user?.username)
    let allRoles: Role[] = $state([])
    let userRoles: UserRoleAssignmentResponse[] = $state([])
    let roleIsAllowed: Record<string, boolean> = $state({})

    // Modal states
    let showExpiryModal = $state(false)
    let editingRole: UserRoleAssignmentResponse | null = $state(null)
    let expiryDate: string | null = $state(null)
    let selectedExpiryPreset: string | null = $state(null)

    // Live countdown tick
    let _tick = $state(0)
    let _tickInterval: ReturnType<typeof setInterval> | null = null

    onMount(() => {
        _tickInterval = setInterval(() => {
            _tick++
        }, 60_000)
    })

    onDestroy(() => {
        if (_tickInterval) {
            clearInterval(_tickInterval)
        }
    })

    // Quick expiry preset options
    const expiryPresets = [
        { label: 'Never', value: null },
        { label: 'Custom...', value: 'custom' },
        { label: '4 hours', value: '4h', ms: 4 * 60 * 60 * 1000 },
        { label: '8 hours', value: '8h', ms: 8 * 60 * 60 * 1000 },
        { label: '12 hours', value: '12h', ms: 12 * 60 * 60 * 1000 },
        { label: '1 day', value: '1d', ms: 24 * 60 * 60 * 1000 },
        { label: '3 days', value: '3d', ms: 3 * 24 * 60 * 60 * 1000 },
        { label: '7 days', value: '7d', ms: 7 * 24 * 60 * 60 * 1000 },
        { label: '30 days', value: '30d', ms: 30 * 24 * 60 * 60 * 1000 },
    ]

    function applyPreset(presetValue: string | null) {
        selectedExpiryPreset = presetValue
        if (presetValue === null) {
            expiryDate = null
            return
        }
        const preset = expiryPresets.find(p => p.value === presetValue)
        if (preset?.ms) {
            const newDate = new Date(Date.now() + preset.ms)
            expiryDate = toLocalISO(newDate)
        } else if (presetValue === 'custom' && expiryDate === null) {
            // The date field only renders once a date exists; start from an hour ahead
            expiryDate = toLocalISO(new Date(Date.now() + 60 * 60 * 1000))
        }
    }

    let allAdminRoles: AdminRole[] = $state([])
    let adminRoleIsAllowed: Record<string, boolean> = $state({})

    const initPromise = init()

    async function init() {
        user = await api.getUser({ id: params.id })
        user.credentialPolicy ??= {}

        allRoles = await api.getRoles()
        userRoles = await api.getUserRoles(user)
        roleIsAllowed = Object.fromEntries(userRoles.map(r => [r.id, true]))
        const allowedRoles = await api.getUserRoles(user)
        roleIsAllowed = Object.fromEntries(allowedRoles.map(r => [r.id, true]))

        allAdminRoles = await api.getAdminRoles()
        const allowedAdmins = await api.getUserAdminRoles({ id: user.id })
        adminRoleIsAllowed = Object.fromEntries(
            allowedAdmins.map(r => [r.id, true]),
        )
    }

    async function update() {
        if (!user) {
            return
        }
        try {
            user = await api.updateUser({
                id: params.id,
                userDataRequest: user,
            })
            error = null
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function remove() {
        if (!user) {
            return
        }
        const warning = await adminAccessWarning({
            kind: 'deleteUser',
            userId: user.id,
        })
        if (confirmWithWarning(`Delete user ${user.username}?`, warning)) {
            await api.deleteUser(user)
            replace('/manage/users')
        }
    }

    async function toggleRole(role: Role) {
        if (!user) {
            return
        }
        // Check if there's an active (non-expired) assignment
        const activeAssignment = userRoles.find(
            r => r.id === role.id && r.isActive,
        )
        // Check if there's an expired assignment
        const expiredAssignment = userRoles.find(
            r => r.id === role.id && r.isExpired,
        )

        if (activeAssignment) {
            await api.deleteUserRole({
                id: user.id,
                roleId: role.id,
            })
            roleIsAllowed = { ...roleIsAllowed, [role.id]: false }
        } else if (expiredAssignment) {
            await api.updateUserRole({
                id: user.id,
                roleId: role.id,
                updateUserRoleRequest: { expiresAt: undefined },
            })
            roleIsAllowed = { ...roleIsAllowed, [role.id]: true }
        } else {
            await api.addUserRole({
                id: user.id,
                roleId: role.id,
            })
            roleIsAllowed = { ...roleIsAllowed, [role.id]: true }
        }

        userRoles = await api.getUserRoles(user)
    }

    function nowLocalISO(): string {
        return toLocalISO(new Date())
    }

    function openExpiryModal(roleAssignment: UserRoleAssignmentResponse) {
        editingRole = roleAssignment
        expiryDate = roleAssignment.expiresAt
            ? toLocalISO(roleAssignment.expiresAt)
            : null
        selectedExpiryPreset = expiryDate ? 'custom' : null
        showExpiryModal = true
    }

    async function saveExpiry() {
        if (!user || !editingRole) {
            return
        }
        try {
            const expiresAt = expiryDate ? new Date(expiryDate) : undefined

            // Validate: expiry must be in the future
            if (expiresAt && expiresAt.getTime() <= Date.now()) {
                error = 'Expiry date must be in the future.'
                return
            }

            if (expiresAt) {
                await api.updateUserRole({
                    id: user.id,
                    roleId: editingRole.id,
                    updateUserRoleRequest: { expiresAt },
                })
            } else {
                await api.updateUserRole({
                    id: user.id,
                    roleId: editingRole.id,
                    updateUserRoleRequest: { expiresAt: undefined },
                })
            }

            showExpiryModal = false
            userRoles = await api.getUserRoles(user)
            error = null
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    function getExpiryStatus(assignment: UserRoleAssignmentResponse): {
        text: string
        class: string
    } {
        // Reference _tick to make this reactive to the interval
        void _tick

        if (assignment.isExpired) {
            return { text: 'Expired', class: 'text-danger' }
        }
        if (!assignment.expiresAt) {
            return { text: 'Permanent', class: 'text-muted' }
        }

        const expiry = new Date(assignment.expiresAt)
        const now = new Date()
        const msUntilExpiry = expiry.getTime() - now.getTime()

        if (msUntilExpiry <= 0) {
            return { text: 'Expired', class: 'text-danger' }
        }

        const totalHours = Math.round(msUntilExpiry / (1000 * 60 * 60))
        const totalDays = Math.round(msUntilExpiry / (1000 * 60 * 60 * 24))

        const text = `Expires in ${formatDistanceToNow(expiry)}`

        const urgencyClass =
            totalHours < 1
                ? 'text-danger'
                : totalDays <= 7
                  ? 'text-warning'
                  : 'text-muted'

        return { text, class: urgencyClass }
    }

    async function toggleAdminRole(role: AdminRole, input: HTMLInputElement) {
        if (!user) {
            return
        }
        if (adminRoleIsAllowed[role.id]) {
            const warning = await adminAccessWarning({
                kind: 'revokeRole',
                userId: user.id,
                roleId: role.id,
            })
            if (
                warning &&
                !confirmWithWarning(
                    `Remove admin role ${role.name} from ${user.username}?`,
                    warning,
                )
            ) {
                // The switch has flipped already.
                input.checked = true
                return
            }
            await api.deleteUserAdminRole({
                id: user.id,
                roleId: role.id,
            })
            adminRoleIsAllowed = { ...adminRoleIsAllowed, [role.id]: false }
        } else {
            await api.addUserAdminRole({
                id: user.id,
                roleId: role.id,
            })
            adminRoleIsAllowed = { ...adminRoleIsAllowed, [role.id]: true }
        }
    }

    async function unlinkFromLdap() {
        try {
            user = await api.unlinkUserFromLdap({ id: params.id })
            error = null
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function autoLinkToLdap() {
        try {
            user = await api.autoLinkUserToLdap({ id: params.id })
            error = null
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<div class="container-max-md user-page-wrapper">
    <Loadable promise={initPromise}>
        {#if user}
            {#if error}
                <Alert color="danger">{error}</Alert>
            {/if}

            <PageSummaryBar title={user?.username ?? ''} subtitle="User" />

            <SectionedForm class="user-form">
                <Section id="info" title="General">
                    <div class="d-flex align-items-center gap-3">
                        <FormGroup
                            floating
                            label="Username"
                            class="flex-grow-1"
                        >
                            <Input
                                bind:value={user.username}
                                disabled={!user.ldapServerId}
                            />
                        </FormGroup>

                        {#if $serverInfo?.hasLdap}
                            <Dropdown class="mb-3">
                                <DropdownToggle
                                    color={user.ldapServerId
                                        ? 'info'
                                        : 'secondary'}
                                    class="d-flex align-items-center gap-2"
                                >
                                    {#if user.ldapServerId}
                                        <Fa icon={faLink} fw />
                                    {/if}
                                    LDAP
                                    <Fa icon={faCaretDown} />
                                </DropdownToggle>
                                <DropdownMenu right={true}>
                                    {#if user.ldapServerId}
                                        <DropdownItem onclick={unlinkFromLdap}>
                                            <Fa icon={faUnlink} fw />
                                            Unlink from LDAP
                                        </DropdownItem>
                                    {:else}
                                        <DropdownItem onclick={autoLinkToLdap}>
                                            <Fa icon={faLink} fw />
                                            Auto-link to LDAP
                                        </DropdownItem>
                                    {/if}
                                </DropdownMenu>
                            </Dropdown>
                        {/if}
                    </div>

                    <FormGroup floating label="Description">
                        <Input bind:value={user.description} />
                    </FormGroup>
                </Section>

                {#if $adminPermissions.usersEdit && user.credentialPolicy}
                    <Section id="credentials" title="Credentials" hideHeading>
                        <CredentialEditor
                            userId={user.id}
                            username={user.username}
                            bind:credentialPolicy={user.credentialPolicy}
                            ldapLinked={!!user.ldapServerId}
                        />
                    </Section>
                {/if}

                <Section id="roles" title="Access roles">
                    <OnboardingHint>
                        <em>Access roles</em>
                        decide which targets this user is allowed to access. Add
                        the same access role to both the user and the target to
                        grant access.
                    </OnboardingHint>

                    <div class="list-group list-group-flush">
                        {#each allRoles as role (role.id)}
                            {const activeAssignment = $derived(
                                userRoles.find(
                                    ur => ur.id === role.id && ur.isActive,
                                ),
                            )}
                            {const expiredAssignment = $derived(
                                userRoles.find(
                                    ur => ur.id === role.id && ur.isExpired,
                                ),
                            )}
                            {const isActive = $derived(!!activeAssignment)}
                            {const isExpired = $derived(
                                !!expiredAssignment && !isActive,
                            )}
                            {const assignment = $derived(
                                activeAssignment ?? expiredAssignment,
                            )}
                            {const expiryStatus = $derived(
                                assignment ? getExpiryStatus(assignment) : null,
                            )}
                            <div
                                class="list-group-item d-flex align-items-center justify-content-between {isExpired
                                    ? 'opacity-75'
                                    : ''}"
                            >
                                <div class="d-flex align-items-center gap-3">
                                    <Input
                                        id="role-{role.id}"
                                        class="mb-0"
                                        type="switch"
                                        onchange={() => toggleRole(role)}
                                        checked={isActive}
                                    />
                                    <div>
                                        <div
                                            class="{isExpired
                                                ? 'text-decoration-line-through text-muted'
                                                : ''}"
                                        >
                                            {role.name}
                                        </div>
                                        {#if isActive && activeAssignment}
                                            <div
                                                class="d-flex gap-2 align-items-center flex-wrap"
                                            >
                                                <small
                                                    class={expiryStatus?.class ??
                                                        ''}
                                                >
                                                    {expiryStatus?.text ?? ''}
                                                </small>
                                                {#if activeAssignment.grantedAt}
                                                    <small
                                                        class="text-muted"
                                                        title={new Date(
                                                            activeAssignment.grantedAt,
                                                        ).toLocaleString()}
                                                    >
                                                        &bull;
                                                        <RelativeDate
                                                            date={new Date(
                                                                activeAssignment.grantedAt,
                                                            )}
                                                        />
                                                    </small>
                                                {/if}
                                            </div>
                                        {:else if isExpired &&
                                            expiredAssignment}
                                            <div
                                                class="d-flex gap-2 align-items-center flex-wrap"
                                            >
                                                <small class="text-danger">
                                                    <span
                                                        class="badge bg-danger bg-opacity-10 text-danger"
                                                    >
                                                        Expired
                                                    </span>
                                                </small>
                                                {#if expiredAssignment.expiresAt}
                                                    <small class="text-muted">
                                                        <RelativeDate
                                                            date={expiredAssignment.expiresAt}
                                                        />
                                                    </small>
                                                {/if}
                                            </div>
                                        {:else if role.description}
                                            <small class="text-muted"
                                                >{role.description}</small
                                            >
                                        {/if}
                                    </div>
                                </div>
                                <div class="d-flex gap-2">
                                    {#if isActive && activeAssignment}
                                        <Button
                                            id="options-button-{role.id}"
                                            color="link"
                                            onclick={() =>
                                                openExpiryModal(
                                                    activeAssignment,
                                                )}
                                        >
                                            <Fa icon={faWrench} />
                                        </Button>
                                        <Tooltip
                                            target="options-button-{role.id}"
                                            delay="500"
                                        >
                                            Options
                                        </Tooltip>
                                    {/if}
                                </div>
                            </div>
                        {/each}
                    </div>
                </Section>

                <Section id="admin-roles" title="Admin roles">
                    <OnboardingHint>
                        Assigning an <em>Admin role</em>
                        will give this user access to this admin area. The
                        default <code>warpgate:admin</code> role gives full
                        access, but you can create more limited roles.
                    </OnboardingHint>

                    <div class="list-group list-group-flush">
                        {#each allAdminRoles as role (role.id)}
                            <label
                                for="admin-role-{role.id}"
                                class="list-group-item list-group-item-action d-flex align-items-center"
                            >
                                <Input
                                    id="admin-role-{role.id}"
                                    class="mb-0 me-2"
                                    type="switch"
                                    onchange={e =>
                                        toggleAdminRole(
                                            role,
                                            e.target as HTMLInputElement,
                                        )}
                                    disabled={!$adminPermissions.adminRolesManage}
                                    checked={adminRoleIsAllowed[role.id]}
                                />
                                <div>
                                    <div>{role.name}</div>
                                    {#if role.description}
                                        <small class="text-muted"
                                            >{role.description}</small
                                        >
                                    {/if}
                                </div>
                                <span class="ms-auto">
                                    <AdminRolePermissionsBadge {role} />
                                </span>
                            </label>
                        {/each}
                    </div>
                </Section>

                <Section id="traffic" title="Network">
                    <FormGroup class="mb-3">
                        <label for="rateLimitBytesPerSecond">
                            Global bandwidth limit
                        </label>
                        <RateLimitInput
                            id="rateLimitBytesPerSecond"
                            bind:value={user.rateLimitBytesPerSecond}
                        />
                    </FormGroup>

                    <AllowedIpRangesEditor bind:ranges={user.allowedIpRanges} />
                </Section>
            </SectionedForm>

            <StickyActionBar>
                {#snippet start()}
                    <a
                        href="/log/user/{params.id}"
                        {@attach link}
                        class="btn btn-secondary"
                    >
                        Audit log
                    </a>
                {/snippet}

                <AsyncButton
                    color="primary"
                    click={update}
                    disabled={!$adminPermissions.usersEdit}
                >
                    Update
                </AsyncButton>

                <AsyncButton
                    color="danger"
                    click={remove}
                    disabled={!$adminPermissions.usersDelete}
                >
                    Remove
                </AsyncButton>
            </StickyActionBar>
        {/if}
    </Loadable>
</div>

<style>
    .user-page-wrapper {
        display: flex;
        flex-direction: column;
        height: 100%;
    }

    .user-form {
        flex: 1;
        min-height: 0;
    }
</style>

<!-- Expiry Modal -->
<Modal isOpen={showExpiryModal} toggle={() => (showExpiryModal = false)}>
    <ModalHeader> Edit assignment: {editingRole?.name} </ModalHeader>
    <ModalBody>
        <!-- Quick expiry presets -->
        <FormGroup floating label="Expiry date">
            <Input
                type="select"
                bind:value={selectedExpiryPreset}
                onchange={() => applyPreset(selectedExpiryPreset)}
            >
                {#each expiryPresets as preset (preset.value)}
                    <option value={preset.value}>{preset.label}</option>
                {/each}
            </Input>
        </FormGroup>

        {#if expiryDate !== null}
            <FormGroup floating label="Expires at">
                <Input
                    type="datetime-local"
                    bind:value={expiryDate}
                    min={nowLocalISO()}
                    oninput={() => {
                        selectedExpiryPreset = 'custom'
                    }}
                />
            </FormGroup>
        {/if}

        {#if error}
            <Alert color="danger">
                {error}
            </Alert>
        {/if}
    </ModalBody>
    <ModalFooter>
        <Button
            class="modal-button"
            color="secondary"
            onclick={() => (showExpiryModal = false)}
        >
            Cancel
        </Button>
        <AsyncButton color="primary" class="modal-button" click={saveExpiry}>
            Save
        </AsyncButton>
    </ModalFooter>
</Modal>
