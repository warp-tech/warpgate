<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import HelpText from 'admin/lib/HelpText.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import type { SsoTestResult } from 'gateway/lib/api'

    interface Props {
        result: SsoTestResult
    }

    let { result }: Props = $props()

    interface Row {
        label: string
        // Copyable when present
        value?: string
        text?: string
        note?: string | false
    }

    const list = (items: string[] | undefined, missing: string) =>
        items ? items.join(', ') || 'none' : missing

    const rows: Row[] = $derived([
        {
            label: 'Warpgate user',
            value: result.matchedUser,
            text: 'none',
            note: result.matchedUser
                ? result.wouldBindCredential &&
                  'A login would bind the pending SSO credential to this subject.'
                : result.wouldCreateUser
                  ? `${result.preferredUsername} would be created.`
                  : 'The login would be refused.',
        },
        {
            label: 'First login claim value',
            value: result.bootstrapValue,
            text: 'none',
        },
        {
            label: 'E-mail',
            value: result.email,
            text: 'not sent',
            note: result.emailVerified === false && 'Not verified.',
        },
        { label: 'Subject', value: result.subject },
        {
            label: 'Username',
            value: result.preferredUsername,
            text: 'not sent',
        },
        { label: 'Groups', text: list(result.groups, 'not sent') },
        {
            label: 'Access roles',
            text: list(result.roles, 'left as they are'),
            note:
                result.managesAllRoles &&
                'Authoritative, all other roles would be removed.',
        },
        { label: 'Admin groups', text: list(result.adminGroups, 'not sent') },
        {
            label: 'Admin roles',
            text: list(result.adminRoles, 'left as they are'),
            note:
                result.managesAllAdminRoles &&
                'Authoritative, all other roles would be removed.',
        },
    ])
</script>

{#if result.error}
    <Alert color="danger">{result.error}</Alert>
{/if}
{#if result.subject}
    {#each rows as row (row.label)}
        {#if row.value}
            <CopyableTextArea label={row.label} value={row.value} />
        {:else}
            <div class="mb-3">
                <!-- svelte-ignore a11y_label_has_associated_control -->
                <label class="d-block">{row.label}</label>
                {row.text}
            </div>
        {/if}
        {#if row.note}
            <HelpText class="mb-3">{row.note}</HelpText>
        {/if}
    {/each}
    <CopyableTextArea
        class="mt-2"
        label="ID token claims"
        value={JSON.stringify(result.idTokenClaims, null, 2)}
    />
    <CopyableTextArea
        class="mt-2"
        label="UserInfo claims"
        value={JSON.stringify(result.userinfoClaims, null, 2)}
    />
{/if}
