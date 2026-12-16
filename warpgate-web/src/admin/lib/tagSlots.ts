import { compareTags } from './tags'

export const HUES = 16
export const STEPS = 3
export const VARIANTS = HUES * STEPS

export function slotKey(key: string, value: string): string {
    return `${key}\0${value}`
}

// FNV-1a over the key and the value, with a final mix so that the low bits
// are as good as the high ones. The same tag gets the same slot everywhere.
export function slotOf(key: string, value: string): number {
    const text = slotKey(key, value)
    let h = 0x811c9dc5
    for (let i = 0; i < text.length; i++) {
        h ^= text.charCodeAt(i)
        h = Math.imul(h, 0x01000193)
    }
    h ^= h >>> 15
    h = Math.imul(h, 0x2c1b3c6d)
    h ^= h >>> 12
    return (h >>> 0) % VARIANTS
}

// Gives every given tag its own slot: start at the slot of its hash and move
// on to the next free one. The tags are taken in a fixed order (by key, then
// by value), so the result only depends on which tags exist. Beyond 48 tags
// the slots cannot all be different, so every tag keeps the slot of its hash.
export function assignSlots(pairs: [string, string][]): Map<string, number> {
    const sorted = [...pairs].sort(compareTags)
    const crowded = sorted.length > VARIANTS
    const taken = new Set<number>()
    const slots = new Map<string, number>()
    for (const [key, value] of sorted) {
        let slot = slotOf(key, value)
        while (!crowded && taken.has(slot)) {
            slot = (slot + 1) % VARIANTS
        }
        taken.add(slot)
        slots.set(slotKey(key, value), slot)
    }
    return slots
}
