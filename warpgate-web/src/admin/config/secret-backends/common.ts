import {
    type AzureCredentials,
    BackendType,
    type SecretBackend,
    type SecretBackendAuth,
    type SecretBackendRequest,
} from 'admin/lib/api'

export const BACKEND_TYPES: {
    type: BackendType
    label: string
    description: string
}[] = [
    {
        type: BackendType.Vault,
        label: 'Hashicorp Vault',
        description: 'KV v2 secrets and SSH certificate signing',
    },
    {
        type: BackendType.Openbao,
        label: 'OpenBao',
        description: 'KV v2 secrets and SSH certificate signing',
    },
    {
        type: BackendType.Azurekeyvault,
        label: 'Azure Key Vault',
        description: 'Secrets, and SSH certificate signing with a vault key',
    },
]

export function backendTypeLabel(type: BackendType): string {
    return BACKEND_TYPES.find(t => t.type === type)?.label ?? type
}

export interface SecretBackendForm {
    name: string
    backendType: BackendType
    address: string
    namespace: string
    // Vault and OpenBao only
    method: Exclude<SecretBackendAuth['method'], 'Azure'>
    mount: string
    token: string
    roleId: string
    secretId: string
    kubernetesRole: string
    azureCredentials: AzureCredentials
    tlsSkipVerify: boolean
    allowedPaths: string[]
    allowedTags: string[]
}

export function newSecretBackendForm(
    backendType: BackendType,
): SecretBackendForm {
    return {
        name: '',
        backendType,
        address: '',
        namespace: '',
        method: 'Token',
        mount: '',
        token: '',
        roleId: '',
        secretId: '',
        kubernetesRole: '',
        azureCredentials: { mode: 'ManagedIdentity' },
        tlsSkipVerify: false,
        allowedPaths: [],
        allowedTags: [],
    }
}

// Login secrets are never returned and stay blank
export function secretBackendToForm(backend: SecretBackend): SecretBackendForm {
    const { auth } = backend
    const form: SecretBackendForm = {
        ...newSecretBackendForm(backend.backendType),
        name: backend.name,
        address: backend.address,
        namespace: backend.namespace ?? '',
        tlsSkipVerify: backend.tlsSkipVerify,
        allowedPaths: [...backend.allowedPaths],
        allowedTags: [...backend.allowedTags],
    }
    if (auth.method === 'Azure') {
        form.azureCredentials = { ...auth.credentials }
        return form
    }
    form.method = auth.method
    if (auth.method === 'AppRole') {
        form.roleId = auth.roleId
        form.mount = auth.mount ?? ''
    } else if (auth.method === 'Kubernetes') {
        form.kubernetesRole = auth.role
        form.mount = auth.mount ?? ''
    }
    return form
}

function formAuth(form: SecretBackendForm): SecretBackendAuth {
    const mount = form.mount || undefined
    if (form.backendType === BackendType.Azurekeyvault) {
        return { method: 'Azure', credentials: form.azureCredentials }
    }
    if (form.method === 'AppRole') {
        return {
            method: 'AppRole',
            roleId: form.roleId,
            secretId: form.secretId,
            mount,
        }
    }
    if (form.method === 'Kubernetes') {
        return { method: 'Kubernetes', role: form.kubernetesRole, mount }
    }
    return { method: 'Token', token: form.token }
}

export function nonBlank(values: string[]): string[] {
    return values.map(v => v.trim()).filter(v => v)
}

export function secretBackendRequest(
    form: SecretBackendForm,
): SecretBackendRequest {
    const isAzure = form.backendType === BackendType.Azurekeyvault
    return {
        name: form.name,
        backendType: form.backendType,
        address: form.address,
        namespace: (!isAzure && form.namespace) || undefined,
        auth: formAuth(form),
        tlsSkipVerify: !isAzure && form.tlsSkipVerify,
        allowedPaths: nonBlank(form.allowedPaths),
        allowedTags: nonBlank(form.allowedTags),
    }
}
