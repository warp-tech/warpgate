#!/usr/bin/env bash
#
# Provision a throwaway Azure key vault, run the Key Vault secret backend tests
# against it, and remove everything again.
#
# There is no Key Vault emulator, so a real vault is the only way to exercise
# the backend. Everything is named with one random suffix and lives in one
# resource group. The vault's firewall only admits the public IP this script
# runs from, and access is Entra ID RBAC only. The trap tears down on success,
# failure and interrupt alike, and purges the vault so its name is not held by
# soft-delete.
#
# It also covers the tag filters and SSH certificate signing: a P-256 key is
# created, the service principal is granted Crypto User, and a certificate is
# signed with it and read back with ssh-keygen -L.
#
# SSH_E2E=1 goes one step further: a small Linux VM is created in the same
# resource group, trusts the vault's signing key as a user CA, and a Warpgate
# SSH target signs its login certificate with that key. The VM's sshd log must
# then show a login accepted on the strength of the CA. The VM is removed with
# the resource group.
#
# Usage:   SUBSCRIPTION=<name or id> tests/azure-keyvault-e2e.sh [pytest args...]
#          KEEP=1 ... tests/azure-keyvault-e2e.sh   # leave the resources up
#          SSH_E2E=1 ... tests/azure-keyvault-e2e.sh # add the VM and SSH step   # leave the resources up
#
set -euo pipefail

# Required and never defaulted: the account's default subscription is whatever
# was last selected, and throwaway resources should not land there by accident.
SUBSCRIPTION="${SUBSCRIPTION:?set SUBSCRIPTION to the subscription name or id to provision in}"
LOCATION="${LOCATION:-westeurope}"
SUFFIX="$(python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8)))')"
RG="wg-kv-e2e-${SUFFIX}"
# Vault names are 3-24 chars: letters, digits and dashes.
VAULT="wgkv${SUFFIX}"
SP_NAME="wg-kv-e2e-${SUFFIX}"
SECRET_NAME="wg-ssh-password"
OTHER_SECRET="wg-not-allowed"
JSON_SECRET="wg-db"
KEEP="${KEEP:-0}"
SSH_E2E="${SSH_E2E:-0}"
VM_NAME="wg-kv-e2e-vm"
VM_SIZE="${VM_SIZE:-Standard_B1s}"
VM_USER="wgadmin"
CA_KEY="wg-ssh-ca"
SSH_TMP=""

SP_APP_ID=""
VAULT_CREATED=0

cleanup() {
    local status=$?
    if [ "$KEEP" = "1" ]; then
        echo
        echo "KEEP=1, leaving these in place; delete them yourself when done:"
        echo "  az keyvault delete --name $VAULT && az keyvault purge --name $VAULT"
        echo "  az group delete --name $RG --yes --no-wait"
        [ -n "$SP_APP_ID" ] && echo "  az ad sp delete --id $SP_APP_ID"
        return $status
    fi
    echo
    echo "==> Tearing down"
    if [ -n "$SSH_TMP" ]; then
        rm -f "${SSH_TMP:?}"/*
        rmdir "$SSH_TMP"
    fi
    # Best-effort: a failure here must not mask the test's own exit status.
    if [ -n "$SP_APP_ID" ]; then
        az ad sp delete --id "$SP_APP_ID" 2>/dev/null \
            && echo "    service principal deleted" \
            || echo "    WARNING: could not delete service principal $SP_APP_ID"
    fi
    if [ "$VAULT_CREATED" = "1" ]; then
        az keyvault delete --name "$VAULT" -o none 2>/dev/null \
            && az keyvault purge --name "$VAULT" -o none 2>/dev/null \
            && echo "    vault $VAULT deleted and purged" \
            || echo "    WARNING: could not delete and purge vault $VAULT"
    fi
    az group delete --name "$RG" --yes --no-wait 2>/dev/null \
        && echo "    resource group $RG deletion started" \
        || echo "    WARNING: could not delete resource group $RG"
    return $status
}
trap cleanup EXIT INT TERM

# Built before anything is provisioned: the tests run whatever binary is in
# target/, so skipping this would test a stale build, or nothing at all.
echo "==> Building warpgate"
(cd "$(dirname "$0")/.." && cargo build -p warpgate --all-features)

echo "==> Subscription"
az account set --subscription "$SUBSCRIPTION"
az account show --query '{name:name, id:id, user:user.name}' -o table
TENANT_ID="$(az account show --query tenantId -o tsv)"

MY_IP="$(python3 -c 'import urllib.request; print(urllib.request.urlopen("https://api.ipify.org").read().decode())')"

echo
echo "==> Creating resource group $RG in $LOCATION"
az group create --name "$RG" --location "$LOCATION" \
    --tags purpose=warpgate-kv-e2e ephemeral=true -o none

echo "==> Creating key vault $VAULT"
# RBAC rather than access policies, so roles are scoped like any other Azure
# resource. Purge protection is left off (Azure refuses an explicit false) so
# the vault can be purged on teardown. The
# firewall denies everything except this machine.
az keyvault create \
    --name "$VAULT" \
    --resource-group "$RG" \
    --location "$LOCATION" \
    --enable-rbac-authorization true \
    --retention-days 7 \
    --default-action Deny \
    --network-acls-ips "$MY_IP/32" \
    --tags purpose=warpgate-kv-e2e ephemeral=true \
    -o none
VAULT_CREATED=1
VAULT_SCOPE="$(az keyvault show --name "$VAULT" --query id -o tsv)"
VAULT_URL="$(az keyvault show --name "$VAULT" --query properties.vaultUri -o tsv)"

echo "==> Granting the signed-in user secret and key access"
# Writing the test secrets and keys and running the DeveloperTools mode all act
# as the signed-in user; owning the vault does not grant data-plane access.
CURRENT_USER_ID="$(az ad signed-in-user show --query id -o tsv)"
for role in "Key Vault Secrets Officer" "Key Vault Crypto Officer"; do
    az role assignment create \
        --assignee-object-id "$CURRENT_USER_ID" \
        --assignee-principal-type User \
        --role "$role" \
        --scope "$VAULT_SCOPE" -o none
done

echo "==> Creating service principal $SP_NAME"
# Reads secrets and signs with keys, which is all the backend needs.
SP_JSON="$(az ad sp create-for-rbac \
    --name "$SP_NAME" \
    --role "Key Vault Secrets User" \
    --scopes "$VAULT_SCOPE" \
    -o json)"
SP_APP_ID="$(echo "$SP_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["appId"])')"
SP_SECRET="$(echo "$SP_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["password"])')"
az role assignment create \
    --assignee "$SP_APP_ID" \
    --role "Key Vault Crypto User" \
    --scope "$VAULT_SCOPE" -o none

echo "==> Waiting for the role assignments to propagate"
# Entra role assignments are eventually consistent; without this the first
# request fails with a 403 that looks like a bug in the backend.
sleep 45

echo "==> Writing the test secrets"
SECRET_VERSION="$(az keyvault secret set --vault-name "$VAULT" --name "$SECRET_NAME" \
    --value hunter2 --query id -o tsv | awk -F/ '{print $NF}')"
az keyvault secret set --vault-name "$VAULT" --name "$OTHER_SECRET" --value other -o none
az keyvault secret set --vault-name "$VAULT" --name "$JSON_SECRET" \
    --value '{"password": "hunter2"}' -o none

echo "==> Writing the tagged secrets and the signing keys"
# The names and values the real-vault tests in warpgate-azure/tests/keyvault.rs
# expect.
az keyvault secret set --vault-name "$VAULT" --name wgtest-tagged --value hunter2 \
    --tags warpgate=true team=a -o none
az keyvault secret set --vault-name "$VAULT" --name wgtest-flag --value flagval \
    --tags warpgate= -o none
az keyvault secret set --vault-name "$VAULT" --name wgtest-untagged --value plainval -o none
az keyvault key create --vault-name "$VAULT" --name wgtest-key --kty EC --curve P-256 \
    --ops sign verify --tags warpgate=true -o none
az keyvault key create --vault-name "$VAULT" --name wgtest-key-plain --kty EC --curve P-256 \
    --ops sign verify -o none

VM_IP=""
if [ "$SSH_E2E" = "1" ]; then
    echo "==> Creating the signing key $CA_KEY"
    az keyvault key create --vault-name "$VAULT" --name "$CA_KEY" --kty EC --curve P-256 \
        --ops sign verify -o none
    SSH_TMP="$(mktemp -d)"
    # The CA's public half, in the one-line form sshd reads.
    az keyvault key download --vault-name "$VAULT" --name "$CA_KEY" --encoding PEM \
        --file "$SSH_TMP/ca.pem"
    ssh-keygen -i -m PKCS8 -f "$SSH_TMP/ca.pem" > "$SSH_TMP/ca.pub"
    ssh-keygen -lf "$SSH_TMP/ca.pub"

    echo "==> Creating the VM $VM_NAME"
    # Only this machine may reach port 22. The VM's own key is a throwaway:
    # logins in the test use certificates, not this key.
    ssh-keygen -q -t ed25519 -N "" -f "$SSH_TMP/vm_key"
    az network nsg create --resource-group "$RG" --name "$VM_NAME-nsg" -o none
    az network nsg rule create --resource-group "$RG" --nsg-name "$VM_NAME-nsg" \
        --name ssh-from-here --priority 100 --access Allow --protocol Tcp \
        --destination-port-ranges 22 --source-address-prefixes "$MY_IP/32" -o none
    VM_IP="$(az vm create --resource-group "$RG" --name "$VM_NAME" --location "$LOCATION" \
        --image Ubuntu2204 --size "$VM_SIZE" --admin-username "$VM_USER" \
        --authentication-type ssh --ssh-key-values "$SSH_TMP/vm_key.pub" \
        --nsg "$VM_NAME-nsg" --public-ip-sku Standard \
        --tags purpose=warpgate-kv-e2e ephemeral=true \
        --query publicIpAddress -o tsv)"

    echo "==> Trusting the vault key as a user CA on the VM"
    # A drop-in rather than an edit of sshd_config: Ubuntu includes
    # sshd_config.d first, and sshd keeps the first value it sees, so this
    # wins over any TrustedUserCAKeys line further down. sshd -T proves it.
    CA_PUB="$(cat "$SSH_TMP/ca.pub")"
    ca_install_output="$(az vm run-command invoke --resource-group "$RG" --name "$VM_NAME" \
        --command-id RunShellScript --query 'value[0].message' -o tsv --scripts "
set -e
echo '$CA_PUB' > /etc/ssh/wg_kv_ca.pub
chmod 644 /etc/ssh/wg_kv_ca.pub
echo 'TrustedUserCAKeys /etc/ssh/wg_kv_ca.pub' > /etc/ssh/sshd_config.d/10-wg-kv-ca.conf
sshd -t
systemctl reload ssh
sshd -T | grep -i '^trustedusercakeys'
")"
    echo "$ca_install_output"
    grep -q '^trustedusercakeys /etc/ssh/wg_kv_ca.pub$' <<<"$ca_install_output" \
        || { echo "ERROR: sshd is not using the vault CA"; exit 1; }

    export WARPGATE_AZURE_TEST_SSH_HOST="$VM_IP"
    export WARPGATE_AZURE_TEST_SSH_USER="$VM_USER"
    export WARPGATE_AZURE_TEST_SSH_CA_KEY="$CA_KEY"
fi

echo
echo "==> Running the tests"
export WARPGATE_AZURE_TEST_KEYVAULT_URL="$VAULT_URL"
export WARPGATE_AZURE_TEST_SECRET_NAME="$SECRET_NAME"
export WARPGATE_AZURE_TEST_SECRET_VERSION="$SECRET_VERSION"
export WARPGATE_AZURE_TEST_OTHER_SECRET="$OTHER_SECRET"
export WARPGATE_AZURE_TEST_JSON_SECRET="$JSON_SECRET"
export WARPGATE_AZURE_TEST_TENANT_ID="$TENANT_ID"
export WARPGATE_AZURE_TEST_CLIENT_ID="$SP_APP_ID"
export WARPGATE_AZURE_TEST_CLIENT_SECRET="$SP_SECRET"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CERT="$(mktemp -d)/wgtest-key-cert.pub"
echo "==> Tags and SSH certificate signing"
(cd "$ROOT" && WARPGATE_AZURE_TEST_CERT_OUT="$CERT" \
    cargo test -p warpgate-azure --all-features --test keyvault -- --ignored)
ssh-keygen -L -f "$CERT"

cd "$ROOT/tests"
poetry run pytest -v --timeout 300 test_secret_backend_azure_keyvault.py "$@"

if [ "$SSH_E2E" = "1" ]; then
    echo
    echo "==> Checking the VM's sshd log for a login accepted on the CA"
    sshd_log="$(az vm run-command invoke --resource-group "$RG" --name "$VM_NAME" \
        --command-id RunShellScript --query 'value[0].message' -o tsv \
        --scripts "journalctl -t sshd --no-pager | grep 'Accepted publickey' || true")"
    echo "$sshd_log"
    grep -Eq "Accepted publickey for $VM_USER .* CA " <<<"$sshd_log" \
        || { echo "ERROR: no login through the vault CA in the sshd log"; exit 1; }
    echo "    login accepted on the vault CA"
fi
