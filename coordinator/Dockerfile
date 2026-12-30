# afterglow-coordinator. Build context: the repo root.
#   docker build -f coordinator/Dockerfile -t afterglow-coordinator .

# -------- Stage 1: Build --------
FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY . .
# The target dir is a cache mount, so copy the binary out in the same step.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p afterglow-coordinator \
    && cp target/release/afterglow-coordinator /afterglow-coordinator

# -------- Stage 2: Runtime --------
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /afterglow-coordinator /usr/local/bin/afterglow-coordinator
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/afterglow-coordinator"]
