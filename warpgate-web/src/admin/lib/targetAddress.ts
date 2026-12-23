import type { TargetOptions } from './api'

type TargetKindName = TargetOptions['kind']
type OptionsOf<K extends TargetKindName> = Extract<TargetOptions, { kind: K }>
type PortKind = {
    [K in TargetKindName]: OptionsOf<K> extends { port: number } ? K : never
}[TargetKindName]

export const DEFAULT_PORTS: { [K in PortKind]: number } = {
    Ssh: 22,
    MySql: 3306,
    Postgres: 5432,
    Rdp: 3389,
    Vnc: 5900,
}
