# syntax=docker/dockerfile:1

# Static musl binary on distroless. The build stage always runs on the *build* platform
# (no QEMU) and cross-compiles to the target architecture with cargo-zigbuild, so a
# multi-arch image costs two native compilations.
#
#   docker buildx build -f deploy/Dockerfile -t blacklister:dev --load .
#   docker buildx build -f deploy/Dockerfile --platform linux/amd64,linux/arm64 .
#
# The build context is the repository root; deploy/Dockerfile.dockerignore (picked up
# automatically by BuildKit) keeps it small.

ARG ZIGBUILD_VERSION=0.24.1

FROM --platform=$BUILDPLATFORM ghcr.io/rust-cross/cargo-zigbuild:${ZIGBUILD_VERSION} AS build

WORKDIR /src

# Install the exact toolchain from rust-toolchain.toml (rustup >= 1.28 does not do it
# implicitly), plus cargo-auditable so the dependency list is embedded in the binary for
# scanners (Grype, Trivy, osv-scanner). These steps come before `ARG TARGETARCH`, so they
# are the same for every target and BuildKit runs them once; `sharing=locked` keeps two
# builds from writing one download cache at the same time.
COPY rust-toolchain.toml ./
RUN --mount=type=cache,target=/usr/local/rustup/downloads,sharing=locked \
    rustup show active-toolchain || rustup toolchain install
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install --locked cargo-auditable

COPY . .

# Download and unpack every dependency once, for all targets. The per-target builds below
# run in parallel on the same registry cache; cargo's own lock lives outside the mounted
# directory, so two builds unpacking at once would collide. They only read it (--frozen).
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo fetch --locked

ARG TARGETARCH
# The release version (e.g. 2026.12.0), compiled into the binary; "dev" keeps the crate
# version with a -dev suffix.
ARG VERSION=dev
ENV SQLX_OFFLINE=true \
    CARGO_INCREMENTAL=0
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,id=blacklister-target-${TARGETARCH} \
    set -eu; \
    if [ "${VERSION}" != dev ]; then export BLACKLISTER_BUILD_VERSION="${VERSION}"; fi; \
    case "${TARGETARCH}" in \
        amd64) target=x86_64-unknown-linux-musl ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    cargo auditable zigbuild --frozen --release --target "${target}" --package blacklister; \
    install -D "target/${target}/release/blacklister" /out/usr/local/bin/blacklister; \
    install -d -m 0750 /out/data

# ---------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian13:nonroot AS runtime

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="blacklister" \
      org.opencontainers.image.description="DNSBL monitor for IP addresses and CIDR ranges with scan scheduling, flap damping and reliable notifications" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="blacklister" \
      org.opencontainers.image.base.name="gcr.io/distroless/static-debian13:nonroot" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=build /out/usr/local/bin/blacklister /usr/local/bin/blacklister
# 65532 is the distroless "nonroot" user; /data holds the SQLite database and backups.
COPY --from=build --chown=65532:65532 /out/data /data

# No database URL in the environment: the default `sqlite://blacklister.db` resolves against
# WORKDIR, i.e. /data/blacklister.db. An image-level BLACKLISTER_DATABASE__URL would collide
# with `database.url_file` (setting both is a configuration error).

USER 65532:65532
WORKDIR /data
VOLUME ["/data"]
EXPOSE 3000

# No shell or curl in the image: the binary probes its own /readyz.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/blacklister", "healthcheck"]

# PID 1 is the binary itself so it receives SIGTERM directly.
ENTRYPOINT ["/usr/local/bin/blacklister"]
CMD ["serve"]
