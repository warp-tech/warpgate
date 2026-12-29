#!/bin/sh
# Starts a temporary dev-mode Vault or OpenBao server with the data that
# server.rs expects, and prints the variables to export
#
#     tests/seed.sh bao|vault [port]
set -eu

cli=${1:?usage: seed.sh bao|vault [port]}
port=${2:-18200}
dir=$(mktemp -d)
token=wgtest-root

"$cli" server -dev -dev-root-token-id="$token" -dev-listen-address="127.0.0.1:$port" \
    >"$dir/server.log" 2>&1 &
pid=$!

export VAULT_ADDR="http://127.0.0.1:$port" BAO_ADDR="http://127.0.0.1:$port"
export VAULT_TOKEN="$token" BAO_TOKEN="$token"

n=0
until "$cli" status >/dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -lt 50 ] || { cat "$dir/server.log" >&2; exit 1; }
    sleep 0.2
done

# The dev server creates the KV v2 mount secret/ on startup
"$cli" kv put -mount=secret wgtest/tagged password=hunter2 user=alice >/dev/null
"$cli" kv metadata put -mount=secret -custom-metadata=warpgate=true -custom-metadata=team=a wgtest/tagged >/dev/null
"$cli" kv put -mount=secret wgtest/flag password=flagval >/dev/null
"$cli" kv metadata put -mount=secret -custom-metadata=warpgate=yes wgtest/flag >/dev/null
"$cli" kv put -mount=secret wgtest/untagged password=plainval >/dev/null
"$cli" kv put -mount=secret wgtest/deep/er/entry password=deepval >/dev/null

"$cli" secrets enable -path=team -version=2 kv >/dev/null
"$cli" kv put -mount=team app/db password=teamval >/dev/null

"$cli" secrets enable -path=ssh ssh >/dev/null
"$cli" write ssh/config/ca generate_signing_key=true >/dev/null
for role in wgtest-role wgtest-other; do
    "$cli" write "ssh/roles/$role" key_type=ca allow_user_certificates=true \
        allow_user_key_ids=true allowed_users='*' default_user=root ttl=5m >/dev/null
done

# May list the mounts and secret/, but not the folder inside it or the roles
"$cli" policy write wgtest-limited - >/dev/null <<EOF
path "sys/mounts" { capabilities = ["read"] }
path "secret/metadata/" { capabilities = ["list"] }
EOF
"$cli" token create -id=wgtest-limited -policy=wgtest-limited >/dev/null

echo "export WARPGATE_VAULT_TEST_ADDR=$VAULT_ADDR WARPGATE_VAULT_TEST_TOKEN=$token"
echo "kill $pid  # logs in $dir/server.log"
