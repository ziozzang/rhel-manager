.PHONY: build test run start restart stop status check-update self-update secdb-build secdb-sync docker-up clean

PID_FILE ?= data/run/rhel-sec-server.pid
LOG_FILE ?= data/run/rhel-sec-server.log
SERVER_ADDR ?= 127.0.0.1:8080
RUN_USER ?=

USER_FLAG := $(if $(RUN_USER),--run-user $(RUN_USER),)

build:
	cargo build --release --workspace

test:
	cargo test --workspace -- --nocapture

# 포그라운드 기동 (기존 rhel-sec-server 자동 감지·정상 종료 + non-root 권한 검증 후 기동)
run: build
	./target/release/rhel-sec-server \
		--replace \
		$(USER_FLAG) \
		--pid-file $(PID_FILE) \
		--addr $(SERVER_ADDR) \
		--secdb data/sec-db/rhel9-sec-db.json \
		--repos data/repos \
		--scans data/uploads \
		--seed-sample data/samples/rhel9-prod-web01.json

# 네이티브 setsid 백그라운드 데몬 기동 / 무중단 교체 재기동 (콘솔/SSH 종료 후 유지 + non-root 강제)
start restart: build
	./target/release/rhel-sec-server \
		--restart \
		$(USER_FLAG) \
		--pid-file $(PID_FILE) \
		--log-file $(LOG_FILE) \
		--addr $(SERVER_ADDR) \
		--secdb data/sec-db/rhel9-sec-db.json \
		--repos data/repos \
		--scans data/uploads \
		--seed-sample data/samples/rhel9-prod-web01.json

# 실행 중인 데몬 정상 종료
stop:
	./target/release/rhel-sec-server --stop --pid-file $(PID_FILE) --addr $(SERVER_ADDR)

# 실행 상태(PID / non-root UID / TTY 세션 분리 여부) 조회
status:
	./target/release/rhel-sec-server --status --pid-file $(PID_FILE) --addr $(SERVER_ADDR)

# GitHub Release 또는 내부망 매니페스트 최신 버전 검사
check-update: build
	./target/release/rhel-sec-server --check-update

# 바이너리 자동 업그레이드(SHA-256 검증 + 원자적 교체 + 실행 중 데몬 자동 재기동)
self-update: build
	./target/release/rhel-sec-server --self-update --pid-file $(PID_FILE) --log-file $(LOG_FILE) --addr $(SERVER_ADDR) $(USER_FLAG)

secdb-build: build
	./target/release/rhel-secdb build-all --rhel-versions 9 -o rhel9-secdb.sqlite.zst

secdb-sync: build
	./target/release/rhel-secdb sync --db rhel9-secdb.sqlite.zst --incremental

docker-up:
	docker compose up --build

clean:
	-./target/release/rhel-sec-server --stop --pid-file $(PID_FILE) --addr $(SERVER_ADDR) 2>/dev/null || true
	cargo clean
	rm -f data/uploads/*.json
	rm -rf data/run
