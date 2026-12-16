import { api, type TagKeyIndex, type TagKind } from 'admin/lib/api'
import { setTagColors } from './tagColorMap.svelte'

// Suggestions are optional: a failed load just means none are offered.
export async function loadTagIndex(kind: TagKind): Promise<TagKeyIndex[]> {
    try {
        const index = await api.getTagIndex({ kind })
        setTagColors(index)
        return index
    } catch {
        return []
    }
}

export function tagValuesOf(index: TagKeyIndex[], key: string): string[] {
    return index.find(e => e.key === key.trim())?.values.map(v => v.value) ?? []
}
