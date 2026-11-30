# Tamis — build, tests et compilation croisée (CGO désactivé : binaires statiques).

VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo dev)
# Convention commune de la suite : version injectée par -X main.version (version.go).
LDFLAGS  := -s -w -X main.version=$(VERSION)
# Exe du sous-système graphique (comme « wails build ») : la ligne de commande
# se rattache à la console parente.
WINLDFLAGS := $(LDFLAGS) -H windowsgui
DIST     := dist
PLATFORMS := windows/amd64 windows/arm64
# Balises exigées par Wails pour une fenêtre de production (sans le CLI Wails).
WINTAGS  := desktop,production
export CGO_ENABLED := 0

.PHONY: all vet test fuzz bench corpus frontend gui cli clean fmt fmt-check build-all windows winres $(PLATFORMS)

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

## build-all : tamis.exe pour windows/amd64 et windows/arm64 dans dist/ (go build, sans le CLI Wails,
## comme GoReleaser ; « make gui » reste disponible avec le CLI Wails)
windows: windows/amd64

build-all: $(PLATFORMS)

$(PLATFORMS): frontend winres
	$(eval OS := $(word 1,$(subst /, ,$@)))
	$(eval ARCH := $(word 2,$(subst /, ,$@)))
	GOOS=$(OS) GOARCH=$(ARCH) go build -trimpath -tags $(WINTAGS) -ldflags "$(WINLDFLAGS)" \
		-o $(DIST)/tamis-$(OS)-$(ARCH).exe .

## winres : icône, manifeste et version de l'exe (rsrc_windows_*.syso)
winres:
	go run ./tools/winres -version $(VERSION) -name "Tamis" -exe tamis -desc "Tamis - lightweight sniffer and local protocol analyzer"

## cli : binaire de la devbox (CLI seule, rejeu de fichiers)
cli:
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/tamis .

clean:
	rm -rf dist build/bin frontend/dist/assets
