<script lang="ts">
    import { FormGroup, Input } from '@sveltestrap/sveltestrap'
    import type {
        ParameterValues,
        SshHostKeyVerificationMode,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Section from 'admin/lib/Section.svelte'
    import Subsection from 'admin/lib/Subsection.svelte'
    import DurationInput from 'common/DurationInput.svelte'
    import ParametersForm from './ParametersForm.svelte'

    let parameters: ParameterValues | undefined = $state()
</script>

<ParametersForm
    title="SSH"
    fields={[
        'sshClientAuthKeyboardInteractive',
        'sshClientAuthPassword',
        'sshClientAuthPublickey',
        'sshHostKeyVerification',
        'sshInactivityTimeoutSeconds',
        'sshKeepaliveIntervalSeconds',
        'sshPostQuantumHostKeyEnabled',
        'sshTargetHandshakeTimeoutSeconds',
    ]}
    bind:parameters
>
    {#snippet children(parameters)}
        <Section id="methods" title="Allowed authentication methods">
            <HelpText>
                Controls which authentication methods are offered to SSH
                clients. Disabling password authentication can help prevent
                brute-force attacks.
            </HelpText>
            <label
                for="sshClientAuthPublickey"
                class="d-flex align-items-center mb-2"
            >
                <Input
                    id="sshClientAuthPublickey"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshClientAuthPublickey}
                />
                <div>Public key authentication</div>
            </label>
            <label
                for="sshClientAuthPassword"
                class="d-flex align-items-center mb-2"
            >
                <Input
                    id="sshClientAuthPassword"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshClientAuthPassword}
                />
                <div>Password authentication</div>
            </label>
            <label
                for="sshClientAuthKeyboardInteractive"
                class="d-flex align-items-center"
            >
                <Input
                    id="sshClientAuthKeyboardInteractive"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshClientAuthKeyboardInteractive}
                />
                <div>
                    Keyboard-interactive authentication (OTP, 2FA prompts)
                </div>
            </label>

            <Subsection title="Target host keys">
                <FormGroup floating label="Unknown host key handling">
                    <select
                        id="sshHostKeyVerification"
                        class="form-select"
                        value={parameters.sshHostKeyVerification ?? 'Prompt'}
                        onchange={e =>
                            (parameters.sshHostKeyVerification = e.currentTarget
                                .value as SshHostKeyVerificationMode)}
                    >
                        <option value="Prompt">
                            Ask the user to trust the key
                        </option>
                        <option value="AutoAccept">
                            Trust and remember the key
                        </option>
                        <option value="AutoReject">Refuse to connect</option>
                        <option value="Ignore">
                            Don't check host keys at all
                        </option>
                    </select>
                </FormGroup>
            </Subsection>
        </Section>

        <Section id="sessions" title="Sessions">
            <DurationInput
                label="Inactivity timeout"
                seconds={parameters.sshInactivityTimeoutSeconds}
                onChange={v => {
                    if (v != null) {
                        parameters.sshInactivityTimeoutSeconds = v
                    }
                }}
                class="mb-2"
            />
            <HelpText>
                Idle sessions are closed after this time. Can be overridden with
                a shorter duration per target.
            </HelpText>
            <DurationInput
                label="Keepalive interval"
                seconds={parameters.sshKeepaliveIntervalSeconds}
                placeholder="No keepalives"
                onChange={v => {
                    parameters.sshKeepaliveIntervalSeconds = v
                }}
                class="mb-3"
            />
            <DurationInput
                label="Target handshake timeout"
                seconds={parameters.sshTargetHandshakeTimeoutSeconds}
                placeholder="Wait indefinitely"
                onChange={v => {
                    parameters.sshTargetHandshakeTimeoutSeconds = v
                }}
                class="mb-2"
            />
            <HelpText>
                Time for a target to accept the connection and finish key
                exchange, including jump hosts.
            </HelpText>
        </Section>

        <Section id="host-keys" title="Host keys">
            <label
                for="sshPostQuantumHostKeyEnabled"
                class="d-flex align-items-center"
            >
                <Input
                    id="sshPostQuantumHostKeyEnabled"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshPostQuantumHostKeyEnabled}
                />
                <div>Offer the ML-DSA-44 + Ed25519 (post-quantum) host key</div>
            </label>
            <HelpText>
                If the ML-DSA key has not been previously enabled, clients that
                already trust Warpgate might report "unknown/changed host key"
                once you enable it. OpenSSH already knows to prefer the known
                key type and will handle this gracefully.
            </HelpText>
        </Section>
    {/snippet}
</ParametersForm>
