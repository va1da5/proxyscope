BIN        := bin/proxyscope
MODULES    := $(notdir $(wildcard modules/examples/*))
DATA       ?= ./data
PLATFORMS  := linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64

.PHONY: all build ui backend release modules test bench run dev-ui clean

all: build

## build: frontend + backend (UI embedded into the binary)
build: ui backend

ui:
	cd frontend && pnpm install --frozen-lockfile && pnpm build
	touch internal/webui/dist/.gitkeep

backend:
	go build -trimpath -ldflags "-s -w" -o $(BIN) ./cmd/proxyscope

## release: UI + backend binaries for every platform in $(PLATFORMS)
release: ui
	for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w" \
			-o $(BIN)-$$os-$$arch$$ext ./cmd/proxyscope || exit 1; \
		if [ $$os = windows ]; then \
			rm -f $(BIN)-$$os-$$arch.zip; \
			zip -jq $(BIN)-$$os-$$arch.zip $(BIN)-$$os-$$arch$$ext || exit 1; \
		fi; \
	done

## modules: build example WASM modules into $(DATA)/modules
modules:
	mkdir -p $(DATA)/modules
	for m in $(MODULES); do \
		GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o $(DATA)/modules/$$m.wasm ./modules/examples/$$m || exit 1; \
	done

test:
	go test ./...
	cd frontend && pnpm lint

bench:
	go test -run XXX -bench . ./internal/proxy

run: backend
	$(BIN) -data $(DATA)

## dev-ui: Vite dev server with hot reload (proxies /api to 127.0.0.1:8081)
dev-ui:
	cd frontend && pnpm dev

clean:
	rm -rf bin internal/webui/dist/assets internal/webui/dist/index.html
