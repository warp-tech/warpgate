<script module lang="ts">
    import {
        api,
        type SecretBackendSummary,
        type SecretReferenceUsage,
        type SecretReferenceUsageInstance,
    } from 'admin/lib/api'

    let backendsPromise: Promise<SecretBackendSummary[]> | null = null

    export function invalidateSecretBackends(): void {
        backendsPromise = null
    }

    export function loadSecretBackends(): Promise<SecretBackendSummary[]> {
        if (!backendsPromise) {
            backendsPromise = api.getSecretBackendsSummary().catch(() => {
                backendsPromise = null
                return []
            })
        }
        return backendsPromise
    }

    loadSecretBackends()

    const REFERENCE_SCHEME = 'secret://'

    export function isSecretRef(v: string | undefined): boolean {
        return (v ?? '').startsWith(REFERENCE_SCHEME)
    }

    interface ParsedRef {
        backend: string
        path: string
        key: string
    }

    function parseSecretRef(v: string): ParsedRef {
        if (!isSecretRef(v)) {
            return { backend: '', path: '', key: '' }
        }
        const rest = v.slice(REFERENCE_SCHEME.length)
        const slash = rest.indexOf('/')
        const backend = slash === -1 ? rest : rest.slice(0, slash)
        const afterBackend = slash === -1 ? '' : rest.slice(slash + 1)
        const hash = afterBackend.indexOf('#')
        const path = hash === -1 ? afterBackend : afterBackend.slice(0, hash)
        const key = hash === -1 ? '' : afterBackend.slice(hash + 1)
        return { backend, path, key }
    }

    function composeSecretRef(p: ParsedRef): string {
        const base = `${REFERENCE_SCHEME}${p.backend}/${p.path}`
        return p.key ? `${base}#${p.key}` : base
    }
</script>

<script lang="ts">
    import { faKeyboard } from '@fortawesome/free-regular-svg-icons'
    import { faKey } from '@fortawesome/free-solid-svg-icons'
    import {
        Button,
        FormGroup,
        Modal,
        ModalBody,
        ModalFooter,
        ModalHeader,
        Tooltip,
    } from '@sveltestrap/sveltestrap'
    import { stringifyError } from 'common/errors'
    import { dequal } from 'dequal'
    import Fa from 'svelte-fa'
    import { uuid } from './helpers'

    interface Props {
        // Undefined when the parent's auth block has no value yet, e.g. right after
        // switching to password auth; treated as empty.
        value?: string
        disabled?: boolean
        // When set, the value may also be entered directly, under this label
        inlineLabel?: string
        // A directly entered value spans several lines, such as a PEM key
        multiline?: boolean
        // A directly entered value may not be left empty
        required?: boolean
        placeholder?: string

        intendedUsage?: SecretReferenceUsageInstance
    }

    let {
        value = $bindable(),
        disabled = false,
        inlineLabel,
        multiline = false,
        required = false,
        placeholder,
        intendedUsage,
    }: Props = $props()

    const id = uuid()

    // svelte-ignore state_referenced_locally
    let refMode = $state(!inlineLabel || isSecretRef(value))
    // A reference set from outside (e.g. the loaded target) switches to
    // reference mode; clearing the value on a mode switch does not switch back.
    $effect(() => {
        if (isSecretRef(value)) {
            refMode = true
        }
    })

    function switchMode(toRef: boolean) {
        value = ''
        if (toRef) {
            open()
        } else {
            refMode = toRef
        }
    }

    let current = $derived(parseSecretRef(value ?? ''))
    let chosen = $derived(
        isSecretRef(value) && Boolean(current.backend && current.path),
    )
    let label = $derived(
        chosen
            ? `${current.backend}: ${current.path}${current.key ? `#${current.key}` : ''}`
            : 'Choose secret…',
    )

    let modalOpen = $state(false)
    let backends = $state<SecretBackendSummary[]>([])
    let backendsLoaded = $state(false)
    let usage = $state<SecretReferenceUsage[]>([])

    // The draft only becomes `value` on Save.
    let draftBackend = $state('')
    let draftPath = $state('')
    let draftKey = $state('')

    // A Key Vault path is `name[/version]`, and the field is optional: it
    // picks a member of a secret whose value is JSON.
    let keyVault = $derived(
        backends.find(b => b.name === draftBackend)?.backendType ===
            'azurekeyvault',
    )
    let draft = $derived(
        composeSecretRef({
            backend: draftBackend,
            path: draftPath,
            key: draftKey,
        }),
    )
    let complete = $derived(
        Boolean(draftBackend && draftPath && (keyVault || draftKey)),
    )
    let sharedWith = $derived(
        (usage.find(u => u.reference === draft)?.usages ?? []).filter(
            u => !dequal(intendedUsage, u),
        ),
    )

    // Usage is per backend; a reply for a backend no longer selected is dropped.
    $effect(() => {
        const id = backends.find(b => b.name === draftBackend)?.id
        usage = []
        if (!modalOpen || !id) {
            return
        }
        let wanted = true
        api.getSecretReferenceUsage({ id })
            .then(list => {
                if (wanted) {
                    usage = list
                }
            })
            .catch(() => {})
        return () => {
            wanted = false
        }
    })

    let testing = $state(false)
    let testResult = $state<{ ok: boolean; error?: string } | null>(null)
    let testSequence = 0

    // Retrieval is checked as the draft changes, after a short pause in typing;
    // a reply for an older draft is dropped.
    $effect(() => {
        const reference = draft
        if (!modalOpen || !complete) {
            testResult = null
            testing = false
            return
        }
        const sequence = ++testSequence
        testResult = null
        const timer = setTimeout(async () => {
            testing = true
            let result: { ok: boolean; error?: string }
            try {
                await api.testSecretResolve({
                    testResolveRequest: { reference },
                })
                result = { ok: true }
            } catch (e) {
                result = { ok: false, error: await stringifyError(e) }
            }
            if (sequence === testSequence) {
                testResult = result
                testing = false
            }
        }, 500)
        return () => clearTimeout(timer)
    })

    function open() {
        draftBackend = current.backend
        draftPath = current.path
        draftKey = current.key
        modalOpen = true
        loadSecretBackends().then(list => {
            backends = list
            backendsLoaded = true
            if (!draftBackend && list.length) {
                draftBackend = list[0]?.name ?? ''
            }
        })
    }

    function save() {
        value = draft
        refMode = true
        modalOpen = false
    }
</script>

<div class="d-flex align-items-center gap-3 flex-grow-1">
    {#if refMode}
        {#if chosen}
            <Tooltip target="SecretRefInput-value-{id}">
                References an external secret
            </Tooltip>
        {/if}
        <Button
            id="SecretRefInput-value-{id}"
            type="button"
            color="secondary"
            class="secret-ref-button d-flex align-items-center gap-2 mb-3"
            {disabled}
            onclick={open}
        >
            <Fa icon={faKey} />
            {label}
        </Button>
        {#if inlineLabel}
            <Tooltip target="SecretRefInput-enterDirectlyButton-{id}">
                Enter directly
            </Tooltip>
            <Button
                id="SecretRefInput-enterDirectlyButton-{id}"
                type="button"
                color="link"
                class="px-1 text-nowrap mb-3 align-self-stretch"
                {disabled}
                onclick={() => switchMode(false)}
            >
                <Fa icon={faKeyboard} />
            </Button>
        {/if}
    {:else}
        <FormGroup floating label={inlineLabel ?? ''} class="flex-grow-1">
            {#if multiline}
                <textarea
                    class="form-control font-monospace h-auto"
                    rows="4"
                    autocomplete="off"
                    {disabled}
                    {required}
                    {placeholder}
                    bind:value
                ></textarea>
            {:else}
                <input
                    class="form-control"
                    type="password"
                    autocomplete="off"
                    {disabled}
                    {required}
                    {placeholder}
                    bind:value
                >
            {/if}
        </FormGroup>
        {#await loadSecretBackends() then backends}
            {#if backends.length}
                <Tooltip target="useSecretButton">Use secret backend</Tooltip>
                <Button
                    id="useSecretButton"
                    type="button"
                    color="link"
                    class="px-0 mb-3 text-nowrap"
                    {disabled}
                    onclick={() => switchMode(true)}
                >
                    <Fa icon={faKey} />
                </Button>
            {/if}
        {/await}
    {/if}
</div>

<Modal isOpen={modalOpen} toggle={() => (modalOpen = false)}>
    <ModalHeader>Secret reference</ModalHeader>
    <ModalBody>
        <FormGroup floating label="Backend">
            <select class="form-select" bind:value={draftBackend}>
                {#each backends as b (b.name)}
                    <option value={b.name}>{b.name} ({b.backendType})</option>
                {/each}
            </select>
            {#if backendsLoaded && !backends.length}
                <div class="form-text text-warning">
                    No secret backends. Add one under
                    <a href="/@warpgate/admin#/config/secret-backends">
                        Config → Secret backends
                    </a
                    >.
                </div>
            {/if}
        </FormGroup>
        {#if keyVault}
            <FormGroup floating label="Secret name (name or name/version)">
                <input
                    class="form-control font-monospace"
                    placeholder="db-password"
                    bind:value={draftPath}
                >
            </FormGroup>
            <FormGroup floating label="Field (optional, for a JSON secret)">
                <input
                    class="form-control font-monospace"
                    placeholder="password"
                    bind:value={draftKey}
                >
            </FormGroup>
        {:else}
            <FormGroup
                floating
                label="Path (mount/path, KV v2, without the data/ segment)"
            >
                <input
                    class="form-control font-monospace"
                    placeholder="secret/myapp"
                    bind:value={draftPath}
                >
            </FormGroup>
            <FormGroup floating label="Field">
                <input
                    class="form-control font-monospace"
                    placeholder="password"
                    bind:value={draftKey}
                >
            </FormGroup>
        {/if}
        {#if sharedWith.length}
            <div class="form-text">
                Also used by
                {#each sharedWith as usage, i}
                    {i ? ', ' : ''}
                    {#if usage.kind === 'Target'}
                        <a href="#/manage/targets/{usage.id}">{usage.name}</a>
                    {:else if usage.kind === 'SsoProvider'}
                        <a href="#/config/sso-providers/{usage.id}">
                            SSO provider {usage.name}
                        </a>
                    {:else}
                        <a href="#/manage/ssh">SSH client key {usage.label}</a>
                    {/if}
                {/each}
            </div>
        {/if}
        {#if testing}
            <div class="text-muted small">Checking…</div>
        {:else if testResult}
            <div
                class={testResult.ok
                    ? 'text-success small'
                    : 'text-danger small'}
            >
                {testResult.ok ? 'Secret is available' : testResult.error}
            </div>
        {/if}
    </ModalBody>
    <ModalFooter>
        <Button
            type="button"
            color="primary"
            class="modal-button"
            disabled={!complete}
            onclick={save}
        >
            Save
        </Button>
        <Button
            type="button"
            color="danger"
            class="modal-button"
            onclick={() => (modalOpen = false)}
        >
            Cancel
        </Button>
    </ModalFooter>
</Modal>

<style lang="scss">
    :global(.secret-ref-button) {
        display: flex;
        text-align: left;
        min-width: 0;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }
</style>
