# syntax=docker/dockerfile:1

# Imagem do Molosk Scanner: o binário estático (musl) numa base Alpine, sem root.
# Multi-arquitetura (linux/amd64 e linux/arm64) por compilação cruzada: o estágio
# de build roda na arquitetura de quem compila e gera o binário da arquitetura de
# destino, sem emulação.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/<dono>/molosk-scanner:X.Y.Z .
#   docker run --rm -v "$PWD:/src" ghcr.io/<dono>/molosk-scanner:X.Y.Z scan .

# 1) compila
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1-alpine AS build
ARG TARGETARCH
# versão gravada no binário; vazia = a do Cargo.toml
ARG VERSION=""
WORKDIR /build
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "arquitetura sem suporte: $TARGETARCH" >&2; exit 1 ;; \
    esac > /target-triple \
 && rustup target add "$(cat /target-triple)"
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN if [ -n "$VERSION" ]; then \
      sed -i "0,/^version = \"[^\"]*\"/s//version = \"$VERSION\"/" Cargo.toml \
   && sed -i "/^name = \"molosk-scanner\"$/{n;s/^version = \"[^\"]*\"/version = \"$VERSION\"/}" Cargo.lock; \
    fi
# o projeto não tem dependência em C: o rust-lld do próprio toolchain liga o binário de qualquer das duas arquiteturas
RUN RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" cargo build --locked --release --target "$(cat /target-triple)" \
 && cp "target/$(cat /target-triple)/release/molosk" /molosk

# 2) só o binário, para quem quer tirá-lo da imagem:
#    docker buildx build --target binary --platform linux/arm64 --output type=local,dest=out .
FROM scratch AS binary
COPY --from=build /molosk /molosk

# 3) imagem final
FROM docker.io/library/alpine:3.22
RUN adduser -D -H -u 10001 molosk
COPY --from=build /molosk /usr/local/bin/molosk
# os certificados das autoridades vão dentro do binário (webpki-roots): não precisa de ca-certificates
USER 10001
WORKDIR /src
ENTRYPOINT ["molosk"]
CMD ["scan", "."]
