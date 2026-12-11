<script lang="ts">
    /**
     * RDP target options — screen 4d.
     *
     * Every boolean here binds into `options` and is written when the parent
     * form saves, so all of them are Checkboxes rather than Toggles.
     *
     * Two of the selects carry real security weight and now say so:
     *   - a TLS 1.0 security level is a downgrade to ciphers that are broken,
     *     not merely old
     *   - certificate verification is off by default for RDP because these
     *     servers almost always present self-signed certificates; that is a
     *     legitimate default and worth stating rather than leaving as an
     *     unexplained unchecked box
     *
     * Only settings every account shares live here. Which Windows accounts the
     * target has, and how each signs in (a stored password or Vault reference,
     * a password the user types, the user's own directory account), are the
     * target's Accounts; who may use which is Access Control. The old "Sign in
     * with" modes and the per-user account assignments moved there.
     */
    import {
        PostQuantumTargetProtocol,
        RdpTargetCompression,
        RdpTlsSecurity,
        type TargetOptionsTargetRdpOptions,
        TlsCryptoLevel,
    } from 'admin/lib/api'
    import PostQuantumOverride from 'admin/lib/PostQuantumOverride.svelte'
    import Callout from 'ui/Callout.svelte'
    import Checkbox from 'ui/Checkbox.svelte'
    import Input from 'ui/Input.svelte'
    import Select from 'ui/Select.svelte'

    interface Props {
        options: TargetOptionsTargetRdpOptions
    }

    let { options = $bindable() }: Props = $props()

    const SECURITY_LEVELS = [
        { value: RdpTlsSecurity.Tls12, label: 'Windows 2016 / 10+ (TLS 1.2)' },
        {
            value: RdpTlsSecurity.Tls12WithLegacyCiphers,
            label: 'Windows 2012 / 8+ (TLS 1.2 with legacy ciphers)',
        },
        {
            value: RdpTlsSecurity.Tls10Unsafe,
            label: 'Windows 2008 R2 or older (TLS 1.0, unsafe ciphers)',
        },
    ]

    // Graphics pipeline is upstream #2621 (RDPEGFX). Upstream labels it
    // experimental; kept as upstream has it rather than judged here.
    const COMPRESSION = [
        { value: RdpTargetCompression.Lossless, label: 'Lossless' },
        { value: RdpTargetCompression.Remotefx, label: 'RemoteFX' },
        {
            value: RdpTargetCompression.GraphicsPipeline,
            label: 'Graphics pipeline (experimental)',
        },
    ]

    const CRYPTO_LEVELS = [
        { value: TlsCryptoLevel.Normal, label: 'Normal' },
        {
            value: TlsCryptoLevel.PostQuantumOnly,
            label: 'Post-quantum key exchange only',
        },
    ]

    const unsafeTls = $derived(
        options.tlsSecurity === RdpTlsSecurity.Tls10Unsafe,
    )
</script>

<h5>Connection</h5>

<div class="row">
    <Input label="Target host" mono bind:value={options.host} />
    <Input
        label="Target port"
        type="number"
        mono
        class="port"
        value={String(options.port)}
        oninput={e => {
            const v = Number.parseInt((e.target as HTMLInputElement).value, 10)
            if (!Number.isNaN(v)) {
                options.port = v
            }
        }}
    />
</div>

<h5>Sign-in</h5>

<!-- Upstream #2754. -->
<Input
    label="Kerberos KDC URL"
    mono
    placeholder="tcp://dc.example.com:88"
    pattern="(tcp|udp|https?)://.+"
    hint="Optional. Enables Kerberos authentication, which accounts in Protected Users require: a tcp://, udp:// or KDC proxy https:// URL. The target host must then be a DNS name, not an IP address."
    bind:value={options.kdcUrl}
/>

<div class="check">
    <Checkbox
        label="Interactive logon"
        hint="For accounts with a stored credential: shows the target's sign-in screen instead of logging on automatically. The credential still passes network-level authentication. Accounts signed in with a password the user types always log on automatically."
        bind:checked={options.interactiveLogon}
    />
</div>
{#if options.interactiveLogon}
    <Callout tone="warning" title="Any account can be signed in to">
        With a stored-credential account, users sign in on Windows' own screen,
        as any account whose password they know. Warpgate records which account,
        but cannot restrict it. Accounts the user types the password of, and
        linked directory accounts, are always held to their account.
    </Callout>
{/if}

<h5>TLS</h5>

<!-- The OpenSSL profiles have no TLS 1.3, and the server would switch a
     post-quantum only target back to TLS 1.2 -->
<Select
    label="Security level"
    options={SECURITY_LEVELS}
    bind:value={options.tlsSecurity}
    onchange={e => {
        const level = (e.currentTarget as HTMLSelectElement).value
        if (level !== RdpTlsSecurity.Tls12) {
            options.cryptoLevel = TlsCryptoLevel.Normal
        }
    }}
/>

{#if options.tlsSecurity === RdpTlsSecurity.Tls12}
    <Select
        label="Crypto level"
        options={CRYPTO_LEVELS}
        value={options.cryptoLevel ?? TlsCryptoLevel.Normal}
        onchange={e => {
            options.cryptoLevel = (e.currentTarget as HTMLSelectElement)
                .value as TlsCryptoLevel
        }}
    />
{/if}
<PostQuantumOverride protocol={PostQuantumTargetProtocol.Rdp} />

{#if unsafeTls}
    <Callout tone="warning" title="TLS 1.0 with unsafe ciphers">
        These ciphers are broken, not merely old — traffic to this target can be
        decrypted by anyone positioned on the path. Only select this for a host
        that genuinely cannot do better, and treat the segment it sits on as
        untrusted.
    </Callout>
{/if}

<div class="check">
    <Checkbox
        label="Verify certificate"
        hint="Off by default: RDP servers almost always present self-signed certificates, which verification would reject."
        bind:checked={options.verifyTls}
    />
</div>

<h5>Quality</h5>

<Select
    label="Compression between Warpgate and target"
    options={COMPRESSION}
    bind:value={options.compression}
    hint="If Warpgate and the RDP server share a network, lossless significantly improves image quality even for a remote client. GNOME Remote Desktop and KDE KRDP require the graphics pipeline."
/>

<style>
    h5 {
        margin: var(--wg-space-xl) 0 var(--wg-space-md);
        font: var(--wg-text-label-md);
        color: var(--wg-text-muted);
    }

    h5:first-child {
        margin-top: 0;
    }

    .row {
        display: flex;
        flex-wrap: wrap;
        gap: var(--wg-space-lg);
        margin-bottom: var(--wg-space-lg);
    }

    .row > :global(*) {
        flex: 1 1 12rem;
        min-width: 0;
    }

    .row > :global(.port) {
        flex: 0 1 8rem;
    }

    .check {
        margin: var(--wg-space-md) 0 var(--wg-space-lg);
    }

</style>
