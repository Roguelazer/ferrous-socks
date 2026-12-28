FROM rust:1.100-slim-bookworm AS chef
RUN cargo install --locked cargo-chef@0.1.79
RUN <<EOF
  mkdir /build
  groupadd -g 1111 build
  useradd -g 1111 -u 1111 -mN build
  chown -R build:build /build
EOF

USER build
WORKDIR /build
ENV CARGO_HOME=/home/build/.cargo

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build

COPY --from=planner /build/recipe.json recipe.json

RUN cargo chef cook --release --recipe-path recipe.json

COPY . .

ARG WRITE_EXECUTABLE_METADATA=1

RUN <<EOF
    cargo build --release --frozen
    mv target/release/ferrous-socks /build
    rm -rf target
EOF

FROM cgr.dev/chainguard/wolfi-base AS run
RUN --mount=target=/var/cache/apk,type=cache,sharing=locked <<EOF
  apk update
  apk add tini
EOF
USER nonroot

COPY --chown=root:root --chmod=755 --from=build /build/ferrous-socks /usr/local/bin/ferrous-socks

LABEL org.opencontainers.image.authors="roguelazer@roguelazer.com" \
      org.opencontainers.image.url="https://github.com/roguelazer/ferrous-socks" \
      org.opencontainers.image.documentation="" \
      org.opencontainers.image.description="The ferrous-socks SOCKS server" \
      org.opencontainers.image.title="ferrous-socks" \
      org.opencontainers.image.vendor="" \
      org.opencontainers.image.licenses="ISC" \
      org.opencontainers.image.source="https://github.com/roguelazer/ferrous-socks" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/wolfi-base"

ENTRYPOINT ["/usr/bin/tini", "--"]

EXPOSE 1080

CMD ["/usr/local/bin/ferrous-socks"]
