FROM docker.io/library/rust:1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
RUN cargo build --locked --release --bin collie-howl && \
    install -m 0755 target/release/collie-howl /collie-howl

FROM docker.io/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /collie-howl /usr/local/bin/collie-howl
RUN install -d -m 0700 -o 65532 -g 65532 /config /data
ENV HOWL_DATA=/data HOWL_LISTEN=0.0.0.0:8080 \
    HOWL_ADMIN_TOKEN_FILE=/run/secrets/howl_admin_token
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/local/bin/collie-howl", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/collie-howl"]
CMD ["serve"]
