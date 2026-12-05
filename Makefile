BINARY := netwatch
PKG := ./cmd/netwatch
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X github.com/Jamels/netwatch/internal/version.Version=$(VERSION) -X github.com/Jamels/netwatch/internal/version.Commit=$(COMMIT) -X github.com/Jamels/netwatch/internal/version.BuildDate=$(DATE)

.PHONY: build test test-race vet cross-build demo-report clean

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

vet:
	go vet ./...

cross-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-darwin-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-darwin-arm64 $(PKG)

demo-report: build
	./$(BINARY) demo --headless --duration 6s --interval 200ms --record --name sample-survey --db /tmp/netwatch-sample.db
	./$(BINARY) export latest --format markdown --output docs/sample-report.md --force --db /tmp/netwatch-sample.db
	rm -f /tmp/netwatch-sample.db /tmp/netwatch-sample.db-wal /tmp/netwatch-sample.db-shm

clean:
	rm -rf $(BINARY) bin/ dist/
