import type { TagKeyIndex } from 'admin/lib/api'

export type Tags = { [key: string]: string }

export const MAX_TAGS = 64
const MAX_NAME_LENGTH = 63
const MAX_PREFIX_LENGTH = 253

// Case-insensitive, with digits compared as numbers; the raw text breaks ties
// so that the order is total
export function compareText(a: string, b: string): number {
    return (
        a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }) ||
        (a < b ? -1 : a > b ? 1 : 0)
    )
}

// The one order tags are shown in: tags with a value first, then the bare
// ones, each by key and then by value
export function compareTags(
    [ak, av]: [string, string],
    [bk, bv]: [string, string],
): number {
    return (
        Number(!av) - Number(!bv) || compareText(ak, bk) || compareText(av, bv)
    )
}

// The same order for the keys of a tag index: a key is bare when no value
// was ever given to it
export function compareIndexKeys(a: TagKeyIndex, b: TagKeyIndex): number {
    return (
        Number(!a.values.length) - Number(!b.values.length) ||
        compareText(a.key, b.key)
    )
}

export function sortedTags(tags: Tags | null | undefined): [string, string][] {
    return Object.entries(tags ?? {}).sort(compareTags)
}

export function tagText(key: string, value: string): string {
    return value ? `${key}:${value}` : key
}

export function tagValueOf(text: string): string {
    return text.slice(tagKeyOf(text).length + 1)
}

export function tagKeyOf(text: string): string {
    const colon = text.indexOf(':')
    return colon < 0 ? text : text.slice(0, colon)
}

// Values of one key match any of them, different keys must all match. This is
// the rule the server applies to the admin lists.
export function tagFilterMatches(tags: Tags, filters: string[]): boolean {
    const byKey = new Map<string, (string | undefined)[]>()
    for (const text of filters) {
        const key = tagKeyOf(text)
        const wanted = byKey.get(key) ?? []
        wanted.push(text.length > key.length ? tagValueOf(text) : undefined)
        byKey.set(key, wanted)
    }
    return [...byKey].every(
        ([key, wanted]) =>
            key in tags &&
            wanted.some(value => value === undefined || tags[key] === value),
    )
}

// What the filter panel offers, counted over the given objects
export function buildTagIndex(all: Tags[]): TagKeyIndex[] {
    const keys = new Map<
        string,
        { count: number; values: Map<string, number> }
    >()
    for (const tags of all) {
        for (const [key, value] of Object.entries(tags)) {
            const entry = keys.get(key) ?? { count: 0, values: new Map() }
            entry.count++
            if (value) {
                entry.values.set(value, (entry.values.get(value) ?? 0) + 1)
            }
            keys.set(key, entry)
        }
    }
    return sortedByKey(
        [...keys].map(([key, entry]) => ({
            key,
            count: entry.count,
            values: [...entry.values].map(([value, count]) => ({
                value,
                count,
            })),
        })),
    )
}

function sortedByKey(index: TagKeyIndex[]): TagKeyIndex[] {
    return index.sort(compareIndexKeys)
}

// `undefined` leaves the `tag` parameter out: an empty array is sent as `tag=`
export function tagQuery(filters: string[]): string[] | undefined {
    return filters.length ? filters : undefined
}

function nameError(name: string): string | null {
    if (name.length > MAX_NAME_LENGTH) {
        return `must be at most ${MAX_NAME_LENGTH} characters`
    }
    if (!/^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(name)) {
        return 'must start and end with a letter or digit and contain only letters, digits, "-", "_" and "."'
    }
    return null
}

function prefixError(prefix: string): string | null {
    if (prefix.length > MAX_PREFIX_LENGTH) {
        return `prefix must be at most ${MAX_PREFIX_LENGTH} characters`
    }
    const validLabel = (label: string) =>
        label.length <= MAX_NAME_LENGTH &&
        /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)
    return prefix.split('.').every(validLabel)
        ? null
        : 'prefix must be a DNS subdomain such as "example.com"'
}

export function tagKeyError(key: string): string | null {
    if (!key) {
        return 'Key is required'
    }
    const slash = key.indexOf('/')
    const error =
        (slash >= 0 ? prefixError(key.slice(0, slash)) : null) ??
        nameError(key.slice(slash + 1))
    return error && `Key ${error}`
}

export function tagValueError(value: string): string | null {
    const error = value ? nameError(value) : null
    return error && `Value ${error}`
}

// One message per row, mirroring the server's rules. Rows with neither a key
// nor a value are ignored, as they are not saved.
export function tagRowErrors(rows: [string, string][]): (string | null)[] {
    const seen = new Set<string>()
    let count = 0
    return rows.map(([rawKey, rawValue]) => {
        const key = rawKey.trim()
        const value = rawValue.trim()
        if (!key && !value) {
            return null
        }
        const error = tagKeyError(key) ?? tagValueError(value)
        if (error) {
            return error
        }
        if (seen.has(key)) {
            return `Duplicate key "${key}"`
        }
        seen.add(key)
        return ++count > MAX_TAGS ? `At most ${MAX_TAGS} tags` : null
    })
}
