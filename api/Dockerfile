# afterglow-api. Build context: the repo root.
#   docker build -f api/Dockerfile -t afterglow-api .

# -------- Stage 1: Build --------
FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY . .
# The target dir is a cache mount, so copy the binary out in the same step.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p afterglow-api \
    && cp target/release/afterglow-api /afterglow-api

# -------- Stage 2: Runtime --------
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /afterglow-api /usr/local/bin/afterglow-api
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/afterglow-api"]
