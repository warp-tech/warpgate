import type { TagKeyIndex } from 'admin/lib/api'
import { assignSlots, slotKey, slotOf } from './tagSlots'

// The slots of the tags that exist, so that no two of them share a color.
// Every page fills it from the tags it can see.
const colors = $state({ slots: new Map<string, number>() })

export function setTagColors(index: TagKeyIndex[]) {
    const pairs = index.flatMap(({ key, values }) =>
        values.map(({ value }) => [key, value] as [string, string]),
    )
    colors.slots = assignSlots(pairs)
}

export function tagSlot(key: string, value: string): number {
    return colors.slots.get(slotKey(key, value)) ?? slotOf(key, value)
}
