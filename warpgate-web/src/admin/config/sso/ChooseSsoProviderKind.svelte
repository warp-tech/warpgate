<script lang="ts">
    import NavListItem from 'common/NavListItem.svelte'
    import { SSO_KINDS } from './common'
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>add an SSO provider</h1>
    </div>

    <div class="narrow-page">
        {#each SSO_KINDS as kind (kind.kind)}
            <NavListItem
                title={kind.label}
                description={kind.description}
                href={`/config/sso-providers/create/${kind.kind}`}
            />
        {/each}
    </div>
</div>
