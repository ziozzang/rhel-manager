FROM rust:1.100-alpine AS builder
RUN apk add --no-cache build-base cmake curl expat-dev expat-static zlib-dev zlib-static
WORKDIR /src
COPY scripts/dev/build-server-solv.sh /usr/local/bin/build-server-solv
ENV LIBSOLV_PREFIX=/opt/solv
RUN build-server-solv "$LIBSOLV_PREFIX"
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY web ./web
COPY tests ./tests
RUN cargo build --release --locked -p rhel-server -p rhel-solv -p rhel-scanner -p rhel-agent-exec

FROM quay.io/rockylinux/rockylinux:9
RUN dnf -y --enablerepo=crb install python3-solv ca-certificates tzdata && dnf clean all
WORKDIR /app
COPY --from=builder /src/target/release/rhel-sec-server /src/target/release/rhel-node-server /src/target/release/rhel-repository-plan /src/target/release/rhel-solv-worker /usr/local/bin/
COPY --from=builder /src/target/release/rhel-sec-scanner /app/dist/rhel-sec-scanner-linux
COPY --from=builder /src/target/release/rhel-agent-exec /app/dist/rhel-agent-exec-linux
COPY licenses /app/dist/licenses
COPY data /app/data
EXPOSE 8080
ENTRYPOINT ["rhel-sec-server"]
CMD ["--addr", "0.0.0.0:8080", "--secdb", "/app/data/sec-db/rhel9-sec-db.json", "--repos", "/app/data/repos", "--scans", "/app/data/uploads", "--seed-sample", "/app/data/samples/rhel9-prod-web01.json"]
