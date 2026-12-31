<script lang="ts">
    import { faCircle } from '@fortawesome/free-regular-svg-icons'
    import {
        faBolt,
        faCircleCheck,
        faExternalLink,
    } from '@fortawesome/free-solid-svg-icons'
    import { ListGroup } from '@sveltestrap/sveltestrap'
    import { api, type SetupState } from 'gateway/lib/api'
    import { reloadServerInfo } from 'gateway/lib/store'
    import Fa from 'svelte-fa'

    let { setupState }: { setupState: SetupState } = $props()

    async function dismiss() {
        if (
            confirm(
                'Dismissing the tutorial will hide the green hints throughout the UI',
            )
        ) {
            await api.dismissTutorial()
            await reloadServerInfo()
        }
    }
</script>

<div class="getting-started-help border-success">
    <div class="d-flex align-items-center mb-3">
        <h2 class="mb-0 text-success d-flex align-items-center gap-3">
            <Fa icon={faBolt} />
            getting started
        </h2>
        <button
            type="button"
            class="btn btn-link ms-auto p-0 text-muted"
            onclick={dismiss}
        >
            Dismiss
        </button>
    </div>

    <ListGroup flush>
        <a
            href="https://warpgate.null.page/docs/?utm_source=app&utm_content=getting-started"
            target="_blank"
            class="list-group-item list-group-item-action d-flex align-items-center"
        >
            <Fa icon={faCircle} />
            <div class="item-text me-auto">
                <div>Check out the documentation</div>
            </div>
            <Fa icon={faExternalLink} />
        </a>

        <a
            href="/@warpgate/admin#/manage/targets/create"
            class="list-group-item list-group-item-action d-flex align-items-center"
        >
            <Fa icon={setupState.hasTargets ? faCircleCheck : faCircle} />
            <div class="item-text">
                <div>Add a target</div>
                <small>
                    Targets are the servers and services that your users will
                    connect to through Warpgate
                </small>
            </div>
        </a>

        <a
            href="/@warpgate/admin#/manage/users/create"
            class="list-group-item list-group-item-action d-flex align-items-center"
        >
            <Fa icon={setupState.hasUsers ? faCircleCheck : faCircle} />
            <div class="item-text">
                <div>Add a non-admin user</div>
                <small>
                    Create separate non-admin user accounts for your users
                </small>
            </div>
        </a>
    </ListGroup>
</div>

<style lang="scss">
    .getting-started-help {
        margin-bottom: 3rem;
        border: 1px solid transparent;
        padding: 1.5rem 0.5rem;
        border-radius: 20px;
        padding: 25px 30px;

        h2 {
            font-family: 'Poppins';
            font-weight: 700;
        }

        .item-text {
            margin-left: 1rem;
        }
    }
</style>
