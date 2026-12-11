# syntax=docker/dockerfile:1.3-labs
# hadolint global ignore=DL3008
FROM rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS build

ENV DEBIAN_FRONTEND=noninteractive

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates-java nodejs default-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && cargo install --locked just@1.4.0

COPY . /opt/warpgate

# Needed to correctly embed the version number and the dirty state flag
COPY .git/ /opt/warpgate/.git/

# for rust-embed determinism
ENV SOURCE_DATE_EPOCH=0

WORKDIR /opt/warpgate

# Which cargo profile to build the binary with.
#
# `release` sets lto = true, and fat LTO on this binary needs more memory than
# a default Docker Desktop VM has: one rustc process holds every crate's IR at
# once and gets SIGKILLed on a 16 GB machine. `release-no-lto` is defined in
# Cargo.toml for exactly this and is otherwise identical — same opt-level, same
# features, same stripping.
#
# `--profile release` is what `--release` expands to, so the default leaves CI
# and the published image byte-identical. docker-compose.yml opts into the other one.
#
# cargo names the output directory after the profile, so the binary is copied
# to a fixed path and the runtime stage copies from there.
ARG CARGO_PROFILE=release

RUN just npm ci \
    && just openapi \
    && just npm run build \
    && cargo build --features mysql,postgres,rdp-openssl-tls \
        --profile "${CARGO_PROFILE}" \
    && cp "target/${CARGO_PROFILE}/warpgate" /warpgate-bin

ARG USER_ID=1000
RUN adduser warpgate --disabled-password --gecos "" --uid ${USER_ID} --home /data --shell /usr/sbin/nologin \
    && mkdir -p /data \
    && chown -R ${USER_ID}:${USER_ID} /data

FROM gcr.io/distroless/cc-debian13
LABEL maintainer=heywoodlh

COPY --from=build /etc/passwd /etc/passwd
COPY --from=build /etc/group /etc/group
COPY --from=build --chown=warpgate:warpgate /data /data
COPY --from=build /warpgate-bin /usr/local/bin/warpgate

VOLUME /data

ENV WARPGATE_CONFIG=/data/warpgate.yaml

HEALTHCHECK CMD ["/usr/local/bin/warpgate", "healthcheck"]

ENV DOCKER=1
USER warpgate
ENTRYPOINT ["/usr/local/bin/warpgate"]
CMD ["run"]
