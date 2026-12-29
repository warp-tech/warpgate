<script lang="ts">
    import { faPlus, faTimes } from '@fortawesome/free-solid-svg-icons'
    import { Button } from '@sveltestrap/sveltestrap'
    import Fa from 'svelte-fa'
    import { newRoleMappingRow, type RoleMappingRow } from './common'

    interface Props {
        rows: RoleMappingRow[]
        // Names of the roles that exist
        roles: string[]
        groupPlaceholder: string
    }

    let { rows = $bindable(), roles, groupPlaceholder }: Props = $props()

    // Role names are matched without regard to case at login
    const known = $derived(new Set(roles.map(role => role.toLowerCase())))
</script>

<div class="mt-3 mb-3">
    {#each rows as row (row.id)}
        <div class="d-flex gap-3 mb-2 align-items-stretch">
            <input
                class="form-control w-25"
                type="text"
                placeholder={groupPlaceholder}
                bind:value={row.group}
            >
            <div class="flex-grow-1 d-flex flex-wrap gap-2 align-items-stretch">
                {#each row.roles as role (role)}
                    {const exists = $derived(known.has(role.toLowerCase()))}
                    <Button
                        class="d-flex gap-2 align-items-center"
                        size="sm"
                        color={exists ? 'secondary' : 'danger'}
                        title={exists
                            ? 'Remove'
                            : 'This role does not exist. Remove'}
                        onclick={() => {
                            row.roles = row.roles.filter(r => r !== role)
                        }}
                    >
                        {role}
                        <Fa icon={faTimes} />
                    </Button>
                {/each}
                <select
                    class="form-select form-select-sm w-auto"
                    aria-label="Add role"
                    onchange={e => {
                        const select = e.currentTarget
                        if (select.value) {
                            row.roles = [...row.roles, select.value]
                        }
                        select.value = ''
                    }}
                >
                    <option value="">Add role…</option>
                    {#each roles.filter(
                        r => !row.roles.includes(r),
                    ) as role (role)}
                        <option value={role}>{role}</option>
                    {/each}
                </select>
            </div>
            <Button
                color="link"
                onclick={() => {
                    rows = rows.filter(r => r.id !== row.id)
                }}
            >
                Remove
            </Button>
        </div>
    {/each}

    <button
        type="button"
        class="btn btn-secondary btn-sm d-flex align-items-center gap-2"
        onclick={() => {
            rows = [...rows, newRoleMappingRow()]
        }}
    >
        <Fa icon={faPlus} />
        Add mapping
    </button>
</div>
