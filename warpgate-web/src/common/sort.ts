import { compare } from 'natural-orderby'

const natural = compare()

export function naturalCompare(a: string, b: string): number {
    return natural(a.toLowerCase(), b.toLowerCase())
}
