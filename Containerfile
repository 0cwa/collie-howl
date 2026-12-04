FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release
FROM debian:bookworm-slim
COPY --from=build /src/target/release/collie-howl /usr/local/bin/collie-howl
ENV HOWL_DATA=/data
# Mount a readable secret at this path, or override the path.
ENV HOWL_ADMIN_TOKEN_FILE=/run/secrets/howl_admin_token
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/collie-howl"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
