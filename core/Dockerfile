# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY data ./data
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --system --no-create-home octus
COPY --from=build /src/target/release/octus-core /usr/local/bin/octus-core
# ARP/ICMP için CAP_NET_RAW gerekir; compose cap_add ile verir, kullanıcı root olmaz.
USER octus
ENTRYPOINT ["octus-core"]
CMD ["--help"]
