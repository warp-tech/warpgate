import './tagColors.scss'
import { tagSlot } from './tagColorMap.svelte'
import { HUES, slotOf } from './tagSlots'

// Neighbouring slots get far apart hues, so that a tag moved on by a
// collision does not end up next to the color it collided with
export function variantClass(slot: number): string {
    return `tag-hue-${(slot * 7) % HUES} tag-step-${Math.floor(slot / HUES)}`
}

// A tag without a value is neutral
export function tagHueClass(key: string, value: string): string {
    return value ? variantClass(tagSlot(key, value)) : 'tag-hue-neutral'
}

// For a whole key, such as a heading with several values below it
export function tagKeyHueClass(key: string): string {
    return `tag-hue-${slotOf(key, '') % HUES} tag-step-1`
}
