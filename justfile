projects := "warpgate warpgate-admin warpgate-common warpgate-db-entities warpgate-db-migrations warpgate-database-protocols warpgate-protocol-ssh warpgate-protocol-mysql warpgate-protocol-postgres warpgate-protocol-redis warpgate-protocol-kubernetes warpgate-protocol-http warpgate-protocol-rdp warpgate-protocol-vnc warpgate-core warpgate-sso warpgate-secrets-vault warpgate-common-cache warpgate-gitops warpgate-resources warpgate-common-http warpgate-web-desktop warpgate-azure warpgate-tls warpgate-aws warpgate-ldap warpgate-ca warpgate-web-clients-common warpgate-desktop-ui warpgate-desktop-auth warpgate-web-ssh warpgate-web"

run *ARGS='run':
    RUST_BACKTRACE=1 cargo run --all-features -- --config config.yaml {{ ARGS }}

run-release *ARGS='run':
    RUST_BACKTRACE=1 cargo run --all-features --release -- --config config.yaml {{ ARGS }}

fmt:
    cargo fmt-toml
    for p in {{ projects }}; do cargo fmt -p $p -v; done

fix *ARGS:
    for p in {{ projects }}; do cargo fix --all-features -p $p {{ ARGS }}; done

clippy *ARGS:
    cargo cranky --workspace --all-features {{ ARGS }}

bless *ARGS:
    for p in {{ projects }}; do cargo bless --manifest-path $p/Cargo.toml {{ ARGS }}; done

test:
    cargo test --workspace --all-features

npm *ARGS:
    cd warpgate-web && npm {{ ARGS }}

npx *ARGS:
    cd warpgate-web && npx {{ ARGS }}

migrate *ARGS:
    cargo run --all-features -p warpgate-db-migrations -- {{ ARGS }}

lint *ARGS:
    cd warpgate-web && npm run lint {{ ARGS }}

svelte-check:
    cd warpgate-web && npm run check

openapi-all:
    cd warpgate-web && npm run openapi:schema:admin && npm run openapi:schema:gateway && npm run openapi:client:admin && npm run openapi:client:gateway

openapi:
    cd warpgate-web && npm run openapi:client:admin && npm run openapi:client:gateway

config-schema:
    cargo run -p warpgate-common --bin config-schema > config-schema.json

gitops-schema:
    cargo run -p warpgate-gitops --bin gitops-schema > gitops-schema.json

cleanup: (fix "--allow-dirty") (clippy "--fix" "--allow-dirty") fmt svelte-check lint

udeps:
    cargo udeps --all-features --all-targets
