# oppacrypt-cli build helpers. Recipe lines start with a tab.
# Single source of truth for the version: cmd/oppacrypt-cli/main.go (var version).
VERSION ?= $(shell sed -n 's/^var version = "\([^"]*\)"/\1/p' cmd/oppacrypt-cli/main.go)
LDFLAGS := -s -w -X main.version=$(VERSION)
PREFIX  ?= /usr/local

.PHONY: build test interop install dist clean print-version

print-version:
	@echo $(VERSION)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o oppacrypt-cli ./cmd/oppacrypt-cli

test:
	go vet ./...
	go test ./...

# Needs root, loop devices, dm-crypt, cryptsetup and the veracrypt CLI.
interop:
	go vet -tags interop ./...
	go test -c -tags interop -o interop.test ./internal/interop
	sudo ./interop.test -test.v

install: build
	sudo install -o root -g root -m 0755 oppacrypt-cli $(PREFIX)/bin/oppacrypt-cli

dist:
	mkdir -p dist
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/oppacrypt-cli-linux-arm64 ./cmd/oppacrypt-cli
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/oppacrypt-cli-linux-amd64 ./cmd/oppacrypt-cli
	cd dist && sha256sum oppacrypt-cli-linux-* > SHA256SUMS

clean:
	go clean
	$(RM) oppacrypt-cli interop.test
	$(RM) -r dist
