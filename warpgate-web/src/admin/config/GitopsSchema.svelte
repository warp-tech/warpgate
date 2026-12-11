<script lang="ts">
    import type { JsonSchema } from 'admin/lib/jsonSchema'
    import SchemaNode from 'admin/lib/SchemaNode.svelte'
    import { link } from 'svelte-spa-router'
    import 'ui/layout.css'
    // `?raw` keeps TypeScript from opening the file, otherwise svelte-check --watch runs out of file handles
    import schema from '../../../../gitops-schema.json?raw'

    const root: JsonSchema = JSON.parse(schema)
</script>

<div class="wg-page-narrow">
    <div class="wg-page-head">
        <h1>GitOps config format</h1>
        <a href="/config/gitops" use:link>GitOps settings</a>
    </div>

    <p class="wg-page-lede">
        A config file holds one or more YAML documents, one resource each.
        Select a resource kind to see its fields.
    </p>

    <SchemaNode schema={root} {root} />
</div>
