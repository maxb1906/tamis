# Tamis — build, tests et compilation croisée (CGO désactivé : binaires statiques).

VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X github.com/maxb1906/tamis/internal/cli.Version=$(VERSION)
export CGO_ENABLED := 0

.PHONY: all vet test fuzz bench corpus frontend gui cli clean fmt fmt-check

all: fmt-check vet test gui

fmt:
	gofmt -w .

fmt-check:
	@out=$$(gofmt -l . | grep -v node_modules); if [ -n "$$out" ]; then echo "Fichiers non formatés :"; echo "$$out"; exit 1; fi

vet: frontend/dist/index.html
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=windows GOARCH=arm64 go vet ./...

test:
	go test ./...

## fuzz : chaque test de fuzzing pendant FUZZTIME (30s par défaut)
FUZZTIME ?= 30s
fuzz:
	@for pkg in ./internal/decode ./internal/source ./internal/proc ./internal/flow; do \
	  for f in $$(go test $$pkg -list '^Fuzz' | grep ^Fuzz); do \
	    echo "== $$pkg $$f"; go test $$pkg -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) || exit 1; \
	  done; \
	done

bench:
	go test ./internal/decode ./internal/engine -run '^$$' -bench . -benchmem

## corpus : régénère testdata/pcap
corpus:
	go run ./tools/genpcap

frontend/dist/index.html:
	cd frontend && npm install --no-audit --no-fund && npm run build

frontend: frontend/dist/index.html

## gui : tamis.exe (GUI + CLI) pour Windows amd64 et arm64
gui:
	wails build -clean -trimpath -platform windows/amd64,windows/arm64 -ldflags "$(LDFLAGS)"

## cli : binaire de la devbox (CLI seule, rejeu de fichiers)
cli:
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/tamis .

clean:
	rm -rf dist build/bin frontend/dist/assets
