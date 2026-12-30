<script lang="ts">
    import { faUser } from '@fortawesome/free-regular-svg-icons'
    import { Badge } from '@sveltestrap/sveltestrap'
    import { adminPermissions } from 'admin/lib/store'
    import Fa from 'svelte-fa'

    let { id, name }: { id: string | undefined; name: string } = $props()
</script>

<Badge
    href={$adminPermissions.usersEdit && id
        ? `#/manage/users/${id}`
        : undefined}
    color="success"
    class="d-flex align-items-center"
>
    <Fa icon={faUser} class="me-2" />
    {name}
</Badge>
