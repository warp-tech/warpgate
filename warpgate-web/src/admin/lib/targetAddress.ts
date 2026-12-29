import type { TargetOptions } from './api'

type TargetKindName = TargetOptions['kind']
type OptionsOf<K extends TargetKindName> = Extract<TargetOptions, { kind: K }>
type PortKind = {
    [K in TargetKindName]: OptionsOf<K> extends { port: number } ? K : never
}[TargetKindName]

const ADDRESS: { [K in TargetKindName]: (_: OptionsOf<K>) => string } = {
    Ssh: hostPort,
    Http: o => o.url,
    MySql: hostPort,
    Postgres: hostPort,
    Kubernetes: o => o.clusterUrl,
    Rdp: hostPort,
    Vnc: hostPort,
    Tcp: hostPort,
}

export const DEFAULT_PORTS: { [K in TargetKindName]: number } = {
    Ssh: 22,
    Http: 80,
    Kubernetes: 8443,
    MySql: 3306,
    Postgres: 5432,
    Rdp: 3389,
    Vnc: 5900,
    Tcp: 1234,
}

function hostPort({ kind, host, port }: OptionsOf<PortKind>): string {
    const defaults: Partial<Record<TargetKindName, number>> = DEFAULT_PORTS
    if (port === defaults[kind]) {
        return host
    }
    return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`
}

export function targetAddress(options: TargetOptions): string {
    // TS can't correlate the indexed function with the narrowed argument.
    const format = ADDRESS[options.kind] as (_: TargetOptions) => string
    return format(options)
}
