# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migrations migrations
COPY src src
# Compiled in: what the app password may do.
COPY deploy/app-password-permissions.txt deploy/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/jmap-rmcp /jmap-rmcp
RUN mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /jmap-rmcp /usr/local/bin/jmap-rmcp
# Volumes start with the ownership of the image's directory.
COPY --from=build --chown=nonroot:nonroot /data /data
ENV JMAP_MCP_DATA_DIR=/data \
    JMAP_MCP_LISTEN=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/local/bin/jmap-rmcp", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/jmap-rmcp"]
CMD ["serve"]
