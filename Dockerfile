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
# versão gravada no binário; vazia = a do Cargo.toml (o sed é o do busybox: nada de extensão do GNU; sem âncora de fim de linha, para valer também com CRLF)
ARG VERSION=""
# limite de tarefas paralelas do cargo, para compilar em máquina pequena; vazio = todos os núcleos
ARG JOBS=""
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
      sed -i "1,/^version = /s/^version = \"[^\"]*\"/version = \"$VERSION\"/" Cargo.toml \
   && sed -i "/^name = \"molosk-scanner\"/{n;s/^version = \"[^\"]*\"/version = \"$VERSION\"/;}" Cargo.lock \
   && grep -q "^version = \"$VERSION\"" Cargo.toml; \
    fi
# o projeto não tem dependência em C: o rust-lld do próprio toolchain liga o binário de qualquer das duas arquiteturas
RUN RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" cargo build --locked --release ${JOBS:+-j "$JOBS"} --target "$(cat /target-triple)" \
 && cp "target/$(cat /target-triple)/release/molosk" /molosk

# 2) só o binário, para quem quer tirá-lo da imagem:
#    docker buildx build --target binary --platform linux/arm64 --output type=local,dest=out .
FROM scratch AS binary
COPY --from=build /molosk /molosk

# 3) imagem final
# Sem RUN neste estágio: ele é da arquitetura de destino, e um RUN aqui exigiria emulação (QEMU) para a
# imagem arm64. O usuário sem root é só o número: não precisa existir em /etc/passwd.
FROM docker.io/library/alpine:3.22
COPY --from=build /molosk /usr/local/bin/molosk
# os certificados das autoridades vão dentro do binário (webpki-roots): não precisa de ca-certificates
USER 10001:10001
WORKDIR /src
ENTRYPOINT ["molosk"]
CMD ["scan", "."]
