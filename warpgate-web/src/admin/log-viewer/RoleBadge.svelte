<script lang="ts">
    import { faCog } from '@fortawesome/free-solid-svg-icons'
    import { Badge } from '@sveltestrap/sveltestrap'
    import { link } from 'common/link'
    import Fa from 'svelte-fa'

    interface Props {
        id: string
        name: string
        type?: 'access' | 'admin'
    }

    let { id, name, type = 'access' }: Props = $props()

    const path = $derived(type === 'admin' ? 'admin-roles' : 'access-roles')
    const color = $derived(type === 'admin' ? 'info' : 'warning')
</script>

<Badge {color} class="d-flex align-items-center">
    <Fa icon={faCog} class="me-2" />
    <a href="/manage/{path}/{id}" {@attach link}>{name}</a>
</Badge>
