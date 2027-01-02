<script lang="ts">
    import { faCog } from '@fortawesome/free-solid-svg-icons'
    import { Badge } from '@sveltestrap/sveltestrap'
    import { link } from 'common/link'
    import Fa from 'svelte-fa'

    let { id, name }: { id: string; name: string } = $props()
</script>

<Badge color="warning" class="d-flex align-items-center">
    <Fa icon={faCog} class="me-2" />
    <a href="/manage/access-roles/{id}" {@attach link}>{name}</a>
</Badge>
