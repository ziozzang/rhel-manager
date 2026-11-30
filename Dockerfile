# Multi-stage static Rust build (zero external crates, musl static linking)
FROM rust:1.83-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates
COPY web ./web

RUN cargo build --release --workspace

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /src/target/release/rhel-sec-server /usr/local/bin/rhel-sec-server
COPY --from=builder /src/target/release/rhel-sec-scanner /app/dist/rhel-sec-scanner-linux
COPY data /app/data

EXPOSE 8080
ENTRYPOINT ["rhel-sec-server"]
CMD ["--addr", "0.0.0.0:8080", "--secdb", "/app/data/sec-db/rhel9-sec-db.json", "--repos", "/app/data/repos", "--scans", "/app/data/uploads", "--seed-sample", "/app/data/samples/rhel9-prod-web01.json"]
