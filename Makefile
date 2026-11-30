.PHONY: build test run secdb-build secdb-sync docker-up clean

build:
	cargo build --release --workspace

test:
	cargo test --workspace -- --nocapture

run: build
	./target/release/rhel-sec-server \
		--addr 0.0.0.0:8080 \
		--secdb data/sec-db/rhel9-sec-db.json \
		--repos data/repos \
		--scans data/uploads \
		--seed-sample data/samples/rhel9-prod-web01.json

secdb-build: build
	./target/release/rhel-secdb build-all --rhel-versions 9 -o rhel9-secdb.sqlite.zst

secdb-sync: build
	./target/release/rhel-secdb sync --db rhel9-secdb.sqlite.zst --incremental

docker-up:
	docker compose up --build

clean:
	cargo clean
	rm -f data/uploads/*.json
