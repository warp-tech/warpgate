import type { Recording } from 'admin/lib/api'
import { fetchNdjson } from 'admin/player/rangeStream'

// First generation in which Kubernetes API recordings have an `index.ndjson`
const INDEXED_GENERATION = 4

// A `data.ndjson` line. The request body is base64 and the response body a byte array
interface DataLine {
    timestamp: string
    request_method: string
    request_path: string
    response_status?: number | null
    request_body: string
    response_body?: number[] | null
}

// An `index.ndjson` line: an exchange's summary and the byte range of its data line
interface IndexLine {
    timestamp: string
    request_method: string
    request_path: string
    response_status: number
    offset: number
    length: number
}

export interface KubernetesObject {
    kind?: string
    columnDefinitions?: { name: string }[]
    items?: {
        metadata: {
            name: string
            namespace: string
        }
    }[]
    rows?: { cells: unknown[] }[]
}

export interface ExchangeBodies {
    request: KubernetesObject | null
    response: KubernetesObject | null
}

export interface Exchange {
    timestamp: Date
    method: string
    path: string
    status?: number
    bodies: () => Promise<ExchangeBodies>
}

// Newest first
export async function loadExchanges(recording: Recording): Promise<Exchange[]> {
    const base = `/@warpgate/admin/api/recordings/${recording.id}`
    let exchanges: Exchange[]
    if (recording.generation < INDEXED_GENERATION) {
        // Older recordings have no index, so the whole data file is read
        const lines = await fetchNdjson<DataLine>(`${base}/data`)
        exchanges = lines.map(line => exchange(line, async () => bodies(line)))
    } else {
        const lines = await fetchNdjson<IndexLine>(`${base}/index`)
        exchanges = lines.map(line =>
            exchange(line, async () =>
                bodies(await fetchDataLine(`${base}/data`, line)),
            ),
        )
    }
    return exchanges.sort(
        (a, b) => b.timestamp.getTime() - a.timestamp.getTime(),
    )
}

function exchange(
    line: DataLine | IndexLine,
    load: () => Promise<ExchangeBodies>,
): Exchange {
    return {
        timestamp: new Date(line.timestamp),
        method: line.request_method,
        path: line.request_path,
        status: line.response_status ?? undefined,
        bodies: load,
    }
}

async function fetchDataLine(
    url: string,
    { offset, length }: IndexLine,
): Promise<DataLine> {
    const response = await fetch(url, {
        headers: { Range: `bytes=${offset}-${offset + length - 1}` },
    })
    // A 200 means the server ignored the range and sent the whole file. A live
    // recording answers 416 until the line is flushed
    if (response.status !== 206) {
        throw new Error(`${response.status} ${response.statusText}`)
    }
    return JSON.parse(await response.text())
}

function bodies(line: DataLine): ExchangeBodies {
    return {
        request: decodeJson(
            Uint8Array.from(atob(line.request_body), c => c.charCodeAt(0)),
        ),
        response: decodeJson(Uint8Array.from(line.response_body ?? [])),
    }
}

function decodeJson(bytes: Uint8Array): KubernetesObject | null {
    try {
        return JSON.parse(new TextDecoder().decode(bytes))
    } catch {
        return null
    }
}
