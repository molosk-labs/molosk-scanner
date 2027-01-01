# syntax=docker/dockerfile:1

# Molosk Scanner image: the static (musl) binary on an Alpine base, running as a
# non-root user. Multi-architecture (linux/amd64 and linux/arm64) by
# cross-compilation: the build stage runs on the builder's own architecture and
# produces the binary for the target architecture, with no emulation.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/molosk-labs/molosk-scanner:X.Y.Z .
#   docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner:X.Y.Z scan .

# 1) build
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1-alpine AS build
ARG TARGETARCH
# version written into the binary; empty = the one in Cargo.toml (the sed is busybox's: no GNU extensions; no end-of-line anchor, so it also works with CRLF)
ARG VERSION=""
# cap on cargo's parallel jobs, to build on a small machine; empty = all cores
ARG JOBS=""
WORKDIR /build
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac > /target-triple \
 && rustup target add "$(cat /target-triple)"
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN if [ -n "$VERSION" ]; then \
      sed -i "1,/^version = /s/^version = \"[^\"]*\"/version = \"$VERSION\"/" Cargo.toml \
   && sed -i "/^name = \"molosk-scanner\"/{n;s/^version = \"[^\"]*\"/version = \"$VERSION\"/;}" Cargo.lock \
   && grep -q "^version = \"$VERSION\"" Cargo.toml; \
    fi
# the project has no C dependency: the toolchain's own rust-lld links the binary for either architecture
RUN RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" cargo build --locked --release ${JOBS:+-j "$JOBS"} --target "$(cat /target-triple)" \
 && cp "target/$(cat /target-triple)/release/molosk" /molosk

# 2) the binary alone, for those who want to take it out of the image:
#    docker buildx build --target binary --platform linux/arm64 --output type=local,dest=out .
FROM scratch AS binary
COPY --from=build /molosk /molosk

# 3) final image
# No RUN in this stage: it belongs to the target architecture, and a RUN here would need emulation (QEMU)
# for the arm64 image. The non-root user is just the number: it does not need to exist in /etc/passwd.
FROM docker.io/library/alpine:3.22
LABEL org.opencontainers.image.title="Molosk Scanner" \
      org.opencontainers.image.description="Local scanner for code quality, suspicious behavior and dependencies. Source code never leaves the machine." \
      org.opencontainers.image.source="https://github.com/molosk-labs/molosk-scanner" \
      org.opencontainers.image.documentation="https://github.com/molosk-labs/molosk-scanner#readme" \
      org.opencontainers.image.vendor="Molosk"
COPY --from=build /molosk /usr/local/bin/molosk
# the certificate authorities ship inside the binary (webpki-roots): no ca-certificates needed
USER 10001:10001
WORKDIR /src
# No HEALTHCHECK: this is a one-shot command-line tool, not a service.
ENTRYPOINT ["molosk"]
CMD ["scan", "."]
