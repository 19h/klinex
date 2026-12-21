.PHONY: build codex test smoke

build: codex
	go build -o klinex .

codex:
	go build -o plugins/klinex/klinex .

test:
	go test ./...
	go vet ./...

smoke: build test
	python3 codex_smoke.py
	python3 smoke.py
