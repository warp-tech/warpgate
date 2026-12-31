<script lang="ts">
    import type { JsonSchema } from 'admin/lib/jsonSchema'
    import SchemaNode from 'admin/lib/SchemaNode.svelte'
    import { link } from 'common/link'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    // `?raw` keeps TypeScript from opening the file, otherwise svelte-check --watch runs out of file handles
    import schema from '../../../../gitops-schema.json?raw'

    const root: JsonSchema = JSON.parse(schema)

    setCurrentSidebarSubtitle(() => 'Config format')
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>gitops config format</h1>
        <a class="ms-auto" href="/config/gitops" {@attach link}>
            GitOps settings
        </a>
    </div>

    <p class="text-muted">
        A config file holds one or more YAML documents, one resource each.
        Select a resource kind to see its fields.
    </p>

    <SchemaNode schema={root} {root} />
</div>
