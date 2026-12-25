<script lang="ts">
    import { faEyeSlash } from '@fortawesome/free-solid-svg-icons'
    import ConnectionInstructions from 'common/ConnectionInstructions.svelte'
    import InfoBox from 'common/InfoBox.svelte'
    import type { ActivatedTicketTargetInfo } from 'gateway/lib/api'
    import { serverInfo } from 'gateway/lib/store'

    interface Props {
        secret: string
        target: ActivatedTicketTargetInfo
    }

    let { secret, target }: Props = $props()
</script>

<InfoBox class="mb-2" variant="warning">
    <strong>Personal use only</strong>
    &mdash; do not share this secret. It grants access as your account.
</InfoBox>
<InfoBox class="mb-3" icon={faEyeSlash}>
    The secret is only shown once &mdash; you won't be able to see it again.
</InfoBox>
<ConnectionInstructions
    targetName={target.name}
    targetKind={target.kind}
    username={$serverInfo?.username}
    ticketSecret={secret}
    targetExternalHost={target.externalHost}
    targetDefaultDatabaseName={target.defaultDatabaseName}
/>
