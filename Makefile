.PHONY: build test lint vuln fuzz demo format clean

BINARY_NAME=laissez
FUZZTIME ?= 20s

build:
	CGO_ENABLED=0 go build -trimpath -o $(BINARY_NAME) .

test:
	go test -race -cover ./...

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Each fuzz target for FUZZTIME (CI runs the same targets for 20s).
fuzz:
	go test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME) ./internal/config
	go test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME) ./internal/spiffeid
	go test -run '^$$' -fuzz '^FuzzParseConnectTarget$$' -fuzztime $(FUZZTIME) ./internal/destination

# Fake GitHub on loopback, laissez in front, curl as an identified agent.
demo:
	./examples/demo/run.sh

format:
	gofmt -w .
	go mod tidy

clean:
	go clean
	rm -f $(BINARY_NAME)
