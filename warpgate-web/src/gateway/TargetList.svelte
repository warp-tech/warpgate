<script lang="ts">
    import 'core-js/actual/map/group-by'

    import { faClipboard } from '@fortawesome/free-regular-svg-icons'
    import {
        faArrowRight,
        faDesktop,
        faEllipsisV,
        faTerminal,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Button,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
        Tooltip,
    } from '@sveltestrap/sveltestrap'
    import TagBadges from 'admin/lib/TagBadges.svelte'
    import TagFilter, { type GroupOption } from 'admin/lib/TagFilter.svelte'
    import TagFilterBadges from 'admin/lib/TagFilterBadges.svelte'
    import { setTagColors } from 'admin/lib/tagColorMap.svelte'
    import {
        buildTagIndex,
        compareText,
        tagFilterMatches,
    } from 'admin/lib/tags'
    import CollapsibleGroupHeader from 'common/CollapsibleGroupHeader.svelte'
    import ConnectionInstructions from 'common/ConnectionInstructions.svelte'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import GettingStarted from 'common/GettingStarted.svelte'
    import { orderForGroupedList, resolveGroup } from 'common/groups'
    import ItemList, {
        type Column,
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import ListOverflowMenu from 'common/ListOverflowMenu.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { TARGET_KIND_LABELS } from 'common/targetKinds'
    import {
        api,
        TargetClickAction,
        TargetKind,
        type TargetSnapshot,
    } from 'gateway/lib/api'
    import { from, map, type Observable } from 'rxjs'
    import { get } from 'svelte/store'
    import Fa from 'svelte-fa'
    import {
        openTargetsInNewTab,
        openTargetsInNewTabForced,
        serverInfo,
        setOpenTargetsInNewTab,
    } from './lib/store'
    import { openWebDesktopSession, openWebSshSession } from './lib/webSessions'

    let instructionsTarget: TargetSnapshot | undefined = $state()
    // The target an in-browser session is being opened for. Opening one can
    // take as long as an administrator takes to approve it, and until then
    // there is nothing else on screen to say the click did anything.
    let openingTarget: TargetSnapshot | undefined = $state()
    let openError: string | undefined = $state()

    const canEditTargets = $derived(
        $serverInfo?.adminPermissions?.targetsEdit ?? false,
    )
    const webClientsEnabled = $derived($serverInfo?.webClientsEnabled ?? true)

    let tagFilters: string[] = $state([])
    let groupFilters: string[] = $state([])
    // Every target the user can reach, whatever the search. The tags and the
    // groups on offer come only from these, never from anywhere else.
    let reachable: TargetSnapshot[] = $state([])
    let tagIndex = $derived(buildTagIndex(reachable.map(t => t.tags ?? {})))
    let groupOptions: GroupOption[] = $derived(
        [
            ...Map.groupBy(
                reachable.filter(t => t.group),
                t => t.group?.id,
            ).values(),
        ]
            .map(targets => ({
                id: targets[0]?.group?.id ?? '',
                name: targets[0]?.group?.name ?? '',
                color: targets[0]?.group?.color,
                count: targets.length,
            }))
            .sort((a, b) => compareText(a.name, b.name)),
    )

    $effect(() => {
        setTagColors(tagIndex)
    })

    function addTagFilter(text: string) {
        if (!tagFilters.includes(text)) {
            tagFilters = [...tagFilters, text]
        }
    }

    function loadTargets(
        options: LoadOptions,
    ): Observable<PaginatedResponse<TargetSnapshot>> {
        const everything = api.getTargets({})
        const found = options.search
            ? api.getTargets({ search: options.search })
            : everything
        const groups = groupFilters
        const tags = tagFilters
        return from(Promise.all([everything, found])).pipe(
            map(([all, matching]) => {
                reachable = all
                const result = matching.filter(
                    t =>
                        (!groups.length ||
                            (!!t.group && groups.includes(t.group.id))) &&
                        tagFilterMatches(t.tags ?? {}, tags),
                )
                const items = orderForGroupedList(result, options.search, {
                    groupId: t => t.group?.id,
                    groupName: t => t.group?.name ?? '',
                    name: t => t.name,
                })
                return { items, offset: 0, total: items.length }
            }),
        )
    }

    function urlForTarget(target: TargetSnapshot): string | undefined {
        if (target.kind === TargetKind.Http) {
            const url = new URL(location.origin)
            if (target.externalHost) {
                url.hostname = target.externalHost
            }
            // Keep the configured path on the portal origin, even if it starts with //.
            const defaultHttpPath = target.defaultHttpPath ?? '/'
            const parsedDefaultHttpPath = new URL(
                defaultHttpPath.startsWith('//')
                    ? `.${defaultHttpPath}`
                    : defaultHttpPath,
                location.origin,
            )
            url.pathname = parsedDefaultHttpPath.pathname
            url.search = parsedDefaultHttpPath.search
            url.hash = parsedDefaultHttpPath.hash
            if (!target.externalHost) {
                url.searchParams.set('warpgate-target', target.name)
            }
            return url.href
        } else if (target.kind === TargetKind.Ssh) {
            return `/@warpgate/#/web-ssh/start/${target.id}`
        } else if (
            target.kind === TargetKind.Vnc ||
            target.kind === TargetKind.Rdp
        ) {
            return `/@warpgate/#/web-desktop/start/${target.id}`
        }
    }

    let defaultConnectableTargetAction = $derived.by(() => {
        const targetClickAction = $serverInfo?.targetClickAction
        if (
            !webClientsEnabled ||
            targetClickAction === TargetClickAction.ShowInstructions
        ) {
            return 'instructions' as const
        } else {
            return 'open' as const
        }
    })

    function defaultTargetAction(target: TargetSnapshot): {
        action: () => void
        kind: 'instructions' | 'open'
    } {
        function instructions() {
            return {
                action: () => {
                    instructionsTarget = target
                },
                kind: 'instructions' as const,
            }
        }
        if (target.kind === TargetKind.Http) {
            return {
                action: () => {
                    // biome-ignore lint/style/noNonNullAssertion: .
                    loadURL(urlForTarget(target)!)
                },
                kind: 'open',
            }
        } else if (target.kind === TargetKind.Ssh) {
            if (defaultConnectableTargetAction === 'instructions') {
                return instructions()
            } else {
                return {
                    action: () =>
                        openInBrowser(target, () =>
                            openWebSshSession(target.id),
                        ),
                    kind: 'open',
                }
            }
        } else if (
            target.kind === TargetKind.Vnc ||
            target.kind === TargetKind.Rdp
        ) {
            if (defaultConnectableTargetAction === 'instructions') {
                return instructions()
            } else {
                return {
                    action: () => openWebDesktopSession(target.id),
                    kind: 'open',
                }
            }
        } else {
            return instructions()
        }
    }

    function selectTarget(target: TargetSnapshot) {
        defaultTargetAction(target).action()
    }

    // A target that needs administrator approval holds this until someone
    // decides, and answers 403 if they say no — so it needs both a sign that
    // it is in progress and somewhere for the refusal to land.
    async function openInBrowser(
        target: TargetSnapshot,
        open: () => void | Promise<void>,
    ) {
        openError = undefined
        openingTarget = target
        try {
            await open()
        } catch (err) {
            openError = await stringifyError(err)
        } finally {
            openingTarget = undefined
        }
    }

    function showInstructions(target: TargetSnapshot) {
        instructionsTarget = target
    }

    function loadURL(url: string) {
        // Only HTTP targets navigate via loadURL. Honour the opt-in preference
        // to open them in a new tab (mirrors how SSH/desktop targets already
        // use window.open) so the target list isn't lost.
        if (get(openTargetsInNewTab)) {
            window.open(url, '_blank')
        } else {
            location.href = url
        }
    }

    function groupInfoFromTarget(target: TargetSnapshot) {
        return resolveGroup(target.group)
    }

    const columns: Column<TargetSnapshot>[] = [
        { id: 'name', cell: nameCell, grow: true },
        { id: 'tags', label: 'Tags', cell: tagsCell },
        {
            id: 'kind',
            label: 'Type',
            cell: kindCell,
            class: 'text-muted small text-end',
        },
        {
            id: 'action',
            label: 'Default action',
            cell: actionCell,
            hiddenByDefault: true,
            class: 'small',
        },
        { id: 'menu', cell: menuCell, class: 'ps-0' },
    ]
</script>

{#snippet nameCell(target: TargetSnapshot)}
    <div class="d-flex align-items-center gap-2">
        {target.name}
    </div>
    {#if target.description}
        <small class="d-block text-muted">
            {target.description}
        </small>
    {/if}
{/snippet}

{#snippet actionCell(target: TargetSnapshot)}
    {const kind = defaultTargetAction(target).kind}
    <div class="d-flex align-items-center gap-1">
        {#if kind === 'instructions'}
            <Fa icon={faClipboard} fw />
            Instructions
        {/if}
        {#if kind === 'open'}
            {#if target.kind === TargetKind.Http}
                <Fa icon={faArrowRight} fw />
                Open
            {/if}
            {#if target.kind === TargetKind.Ssh}
                <Fa icon={faTerminal} fw />
                Open terminal
            {/if}
            {#if target.kind === TargetKind.Rdp ||
                target.kind === TargetKind.Vnc}
                <Fa icon={faDesktop} fw />
                Open desktop
            {/if}
        {/if}
    </div>
{/snippet}

{#snippet tagsCell(target: TargetSnapshot)}
    {#if Object.keys(target.tags ?? {}).length}
        <TagBadges
            tags={target.tags}
            onselect={addTagFilter}
            width="min(20rem, 40vw)"
        />
    {/if}
{/snippet}

{#snippet kindCell(target: TargetSnapshot)}
    {TARGET_KIND_LABELS[target.kind]}
{/snippet}

{#snippet menuCell(target: TargetSnapshot)}
    <Dropdown>
        <DropdownToggle
            color="link"
            size="sm"
            aria-label={`More actions for ${target.name}`}
            onclick={e => {
                e.preventDefault()
                e.stopPropagation()
            }}
        >
            <Fa icon={faEllipsisV} fw />
        </DropdownToggle>
        <DropdownMenu end>
            {#if target.kind === TargetKind.Ssh && webClientsEnabled}
                <DropdownItem
                    onclick={e => {
                        void openInBrowser(target, () =>
                            openWebSshSession(target.id),
                        )
                        e.preventDefault()
                        e.stopPropagation()
                    }}
                >
                    Web terminal
                </DropdownItem>
            {/if}
            {#if (target.kind === TargetKind.Vnc ||
                target.kind === TargetKind.Rdp) &&
                webClientsEnabled}
                <DropdownItem
                    onclick={e => {
                        openWebDesktopSession(target.id)
                        e.preventDefault()
                        e.stopPropagation()
                    }}
                >
                    Web desktop
                </DropdownItem>
            {/if}
            <DropdownItem
                onclick={e => {
                    showInstructions(target)
                    e.preventDefault()
                    e.stopPropagation()
                }}
            >
                Connection instructions
            </DropdownItem>
            {#if canEditTargets}
                <DropdownItem
                    href={`/@warpgate/admin#/manage/targets/${target.id}`}
                    onclick={e => e.stopPropagation()}
                >
                    Edit target
                </DropdownItem>
            {/if}
        </DropdownMenu>
    </Dropdown>
{/snippet}

{#if $serverInfo?.setupState}
    <GettingStarted setupState={$serverInfo?.setupState} />
{/if}

{#if openingTarget}
    <Alert color="info">
        Connecting to {openingTarget.name}. If this target needs approval, it
        will start once an administrator approves it.
    </Alert>
{/if}

{#if openError}
    <Alert color="danger">{openError}</Alert>
{/if}

<ItemList
    load={loadTargets}
    showSearch={true}
    groupObject={groupInfoFromTarget}
    groupKey={group => group.id}
    storageKey="gateway-targets"
    {columns}
    filtered={tagFilters.length > 0 || groupFilters.length > 0}
    reloadOn={`${tagFilters.join()}|${groupFilters.join()}`}
    virtual
>
    {#snippet searchAddon()}
        <TagFilter
            index={tagIndex}
            groups={groupOptions}
            bind:filters={tagFilters}
            bind:groupFilters
        />
    {/snippet}
    {#snippet belowSearch()}
        <TagFilterBadges
            groups={groupOptions}
            bind:filters={tagFilters}
            bind:groupFilters
        />
    {/snippet}
    {#snippet header(items, groupControls, columnControls)}
        {#if items?.length}
            <ListOverflowMenu {groupControls} {columnControls}>
                <div class="dropdown-header">Preferences</div>
                <DropdownItem>
                    <!-- A disabled input doesn't emit the pointer events the
                    tooltip needs, so the wrapper carries the target id. -->
                    <div id="openTargetsInNewTabSwitch">
                        <Input
                            type="switch"
                            checked={$openTargetsInNewTab}
                            disabled={$openTargetsInNewTabForced}
                            label="Open targets in a new tab"
                            onchange={e =>
                                setOpenTargetsInNewTab(
                                    (e.currentTarget as HTMLInputElement)
                                        .checked,
                                )}
                            onmousedown={e => e.stopPropagation()}
                        />
                    </div>
                    {#if $openTargetsInNewTabForced}
                        <Tooltip
                            delay="250"
                            target="openTargetsInNewTabSwitch"
                            animation
                        >
                            Managed by the administrator
                        </Tooltip>
                    {/if}
                </DropdownItem>
            </ListOverflowMenu>
        {/if}
    {/snippet}
    {#snippet empty()}
        {#if $serverInfo?.setupState}
            {#if $serverInfo?.setupState?.hasTargets}
                <OnboardingHint>
                    You have created a target, but have no access to it. To get
                    access to targets, both your user and the target have to
                    have the same <em>access role</em> assigned to them.
                </OnboardingHint>
            {:else}
                <OnboardingHint>
                    This is your <em>user's homepage</em>. <br>
                    Targets that your user is allowed to access will appear
                    here.
                </OnboardingHint>
            {/if}
        {/if}
        <EmptyState
            title="You don't have access to any targets yet"
            hint={`Ask an administrator to give ${$serverInfo?.username ?? 'your account'} a role with the targets you need.`}
        />
    {/snippet}
    {#snippet groupHeader(group, state)}
        <CollapsibleGroupHeader {group} {state} />
    {/snippet}
    {#snippet item(target, cells)}
        {@const url = urlForTarget(target)}
        <a
            class="list-group-item list-group-item-action target-item gap-3"
            href={url}
            target={target.kind === TargetKind.Http && $openTargetsInNewTab
                ? '_blank'
                : undefined}
            onclick={e => {
                if (e.metaKey || e.ctrlKey) {
                    return
                }
                e.preventDefault()
                e.stopPropagation()
                selectTarget(target)
            }}
            role={url ? undefined : 'button'}
            tabindex={url ? undefined : 0}
            onkeydown={e => {
                // Without an href there is no native activation. Keys from the
                // nested menu toggle and items bubble here and must be left alone.
                if (e.target !== e.currentTarget) {
                    return
                }
                if (!url && (e.key === 'Enter' || e.key === ' ')) {
                    e.preventDefault()
                    selectTarget(target)
                }
            }}
        >
            {@render cells(target)}
        </a>
    {/snippet}
</ItemList>

<Modal
    isOpen={!!instructionsTarget}
    toggle={() => (instructionsTarget = undefined)}
    size="lg"
>
    <ModalBody>
        {#if instructionsTarget}
            <ConnectionInstructions
                targetName={instructionsTarget.name}
                username={$serverInfo?.username}
                targetKind={instructionsTarget.kind ?? TargetKind.Ssh}
                targetDefaultDatabaseName={instructionsTarget.kind ===
                    TargetKind.MySql ||
                instructionsTarget.kind === TargetKind.Postgres
                    ? instructionsTarget.defaultDatabaseName
                    : undefined}
            />
        {/if}
    </ModalBody>
    <ModalFooter>
        {#if instructionsTarget?.kind === TargetKind.Ssh && webClientsEnabled}
            {@const sshTarget = instructionsTarget}
            <Button
                color="primary"
                class="d-flex align-items-center justify-content-center gap-2 modal-button"
                onclick={() =>
                    openInBrowser(sshTarget, () =>
                        openWebSshSession(sshTarget.id),
                    )}
            >
                <Fa icon={faTerminal} />
                Web terminal
            </Button>
        {/if}
        <Button
            color="secondary"
            class="modal-button"
            block
            on:click={() => {
                instructionsTarget = undefined
            }}
        >
            Close
        </Button>
    </ModalFooter>
</Modal>

<style lang="scss">
    .target-item {
        display: flex;
        align-items: center;
        cursor: pointer;
    }
</style>
