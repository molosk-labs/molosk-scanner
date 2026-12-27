.PHONY: build test lint scan docker-build docker-scan docker-pull docker-scan-published config clean

# Folder scanned by the docker-* targets (default: this repository).
MOLOSK_SCAN_PATH ?= .
export MOLOSK_SCAN_PATH

PUBLISHED = docker compose -f compose.yaml -f compose.ghcr.yaml

build:
	cargo build --release

test:
	cargo test

lint:
	cargo clippy --all-targets -- -D warnings

scan:
	cargo run --release -- scan $(MOLOSK_SCAN_PATH)

docker-build:
	docker compose build

docker-scan:
	docker compose run --rm scanner

docker-pull:
	$(PUBLISHED) pull

docker-scan-published:
	$(PUBLISHED) run --rm scanner

config:
	docker compose config

clean:
	docker compose down --rmi local --remove-orphans
	cargo clean
