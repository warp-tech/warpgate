<script lang="ts">
    import NavListItem from 'common/NavListItem.svelte'
    import { BACKEND_TYPES } from './common'
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>add a secret backend</h1>
    </div>

    <div class="narrow-page">
        {#each BACKEND_TYPES as { type, label, description } (type)}
            <NavListItem
                title={label}
                {description}
                href={`/config/secret-backends/create/${type}`}
            />
        {/each}
    </div>
</div>
