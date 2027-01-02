<script lang="ts">
    import { Alert, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import AzureCredentialsForm from 'admin/lib/AzureCredentialsForm.svelte'
    import { BackendType, type SecretBackend } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import SectionedForm from 'admin/lib/SectionedForm.svelte'
    import InfoBox from 'common/InfoBox.svelte'
    import {
        backendTypeLabel,
        nonBlank,
        type SecretBackendForm,
    } from './common'
    import FilterListEditor from './FilterListEditor.svelte'

    interface Props {
        form: SecretBackendForm
        // Absent while creating
        backend?: SecretBackend
    }

    let { form = $bindable(), backend }: Props = $props()

    const isAzure = $derived(form.backendType === BackendType.Azurekeyvault)

    // Only the saved sign-in method has a stored secret. A blank field keeps it
    const secretStored = $derived(
        isAzure
            ? backend?.auth.method === 'Azure' &&
                  backend.auth.credentials.mode === form.azureCredentials.mode
            : backend?.auth.method === form.method,
    )
    const secretPlaceholder = $derived(secretStored ? 'Unchanged' : '')
</script>

<SectionedForm>
    <Section id="general" title="General">
        <FormGroup floating label="Name">
            <Input
                type="text"
                required
                pattern="[A-Za-z0-9._\-]+"
                maxlength={64}
                bind:value={form.name}
            />
        </FormGroup>
        {#if backend && !isAzure}
            <FormGroup floating label="Type">
                <Input type="select" bind:value={form.backendType}>
                    {#each ['vault', 'openbao'] as const as type (type)}
                        <option value={type}>{backendTypeLabel(type)}</option>
                    {/each}
                </Input>
            </FormGroup>
        {/if}

        <FormGroup
            floating
            label={isAzure ? 'Vault URL' : 'Address'}
            class="mt-4"
        >
            <Input
                type="url"
                required
                pattern={isAzure ? 'https://.*' : undefined}
                placeholder={isAzure
                    ? 'https://my-vault.vault.azure.net'
                    : 'https://vault.example.com:8200'}
                bind:value={form.address}
            />
        </FormGroup>
        {#if !isAzure}
            <Input
                type="switch"
                label="Skip TLS certificate verification"
                bind:checked={form.tlsSkipVerify}
            />
        {/if}
    </Section>

    <Section id="authentication" title="Authentication">
        {#if isAzure}
            <AzureCredentialsForm
                bind:credentials={form.azureCredentials}
                {secretStored}
            />
        {:else}
            <FormGroup floating label="Method">
                <Input type="select" bind:value={form.method}>
                    <option value="Token">Token</option>
                    <option value="AppRole">AppRole</option>
                    <option value="Kubernetes">Kubernetes</option>
                </Input>
            </FormGroup>
            {#if form.method === 'Token'}
                <FormGroup floating label="Token">
                    <Input
                        type="password"
                        autocomplete="off"
                        required={!secretStored}
                        placeholder={secretPlaceholder}
                        bind:value={form.token}
                    />
                </FormGroup>
            {:else if form.method === 'AppRole'}
                <FormGroup floating label="Role ID">
                    <Input type="text" required bind:value={form.roleId} />
                </FormGroup>
                <FormGroup floating label="Secret ID">
                    <Input
                        type="password"
                        autocomplete="off"
                        required={!secretStored}
                        placeholder={secretPlaceholder}
                        bind:value={form.secretId}
                    />
                </FormGroup>
                <FormGroup floating label="Auth mount (default: approle)">
                    <Input type="text" bind:value={form.mount} />
                </FormGroup>
            {:else}
                <FormGroup floating label="Role">
                    <Input
                        type="text"
                        required
                        bind:value={form.kubernetesRole}
                    />
                </FormGroup>
                <FormGroup floating label="Auth mount (default: kubernetes)">
                    <Input type="text" bind:value={form.mount} />
                </FormGroup>
            {/if}

            <FormGroup floating label="Namespace (optional)" class="mt-4">
                <Input type="text" bind:value={form.namespace} />
            </FormGroup>
        {/if}
    </Section>

    <Section id="access" title="Allowed items">
        <FilterListEditor
            bind:values={form.allowedPaths}
            label={isAzure
                ? 'Allowed names (none: any)'
                : 'Allowed path prefixes (none: any)'}
            placeholder={isAzure
                ? 'e.g. warpgate-ssh-ca'
                : 'e.g. secret/warpgate/'}
            addLabel={isAzure ? 'Add name' : 'Add prefix'}
        />
        {#if form.allowedPaths.length > 0}
            <InfoBox>
                {#if isAzure}
                    Exact secret or key names; each covers every version. One
                    list serves both: allowing the key
                    <code>ssh-ca</code>
                    also allows a secret named <code>ssh-ca</code>.
                {:else}
                    Use <code>[mount]/[path]</code>
                    for KV secrets,
                    <code>[mount]/sign/[role]</code>
                    for SSH certificate signing.
                {/if}
            </InfoBox>
        {/if}

        <FilterListEditor
            bind:values={form.allowedTags}
            label="Allowed tags"
            placeholder="key=value, or key"
            addLabel="Add tag"
            pattern="[^=]+(=.*)?"
        />
        {#if form.allowedTags.length > 0}
            <InfoBox>
                {#if isAzure}
                    A secret or key carrying one of these tags is allowed
                    whatever its name, in addition to the names above.
                {:else}
                    An entry whose KV v2 custom metadata has one of these tags
                    is allowed whatever its path, in addition to the prefixes
                    above. SSH roles have no tags, so only a prefix allows one.
                {/if}
                <strong>
                    Anyone who can edit an item's tags
                    {isAzure
                        ? '(Key Vault Secrets Officer, Crypto Officer or Crypto User)'
                        : '(write access to its custom metadata)'}
                    can make it available through this backend.
                </strong>
            </InfoBox>
        {/if}

        {#if !isAzure &&
            nonBlank(form.allowedTags).length &&
            !nonBlank(form.allowedPaths).length}
            <Alert color="warning" class="mt-2 mb-0">
                SSH roles have no tags. With tags but no path prefix, no SSH
                target can sign with this backend.
            </Alert>
        {/if}
    </Section>
</SectionedForm>
