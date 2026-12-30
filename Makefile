.PHONY: build test test-spire lint vuln fuzz demo demo-gif format clean

BINARY_NAME=laissez
FUZZTIME ?= 20s

build:
	CGO_ENABLED=0 go build -trimpath -o $(BINARY_NAME) .

test:
	go test -race -cover ./...

# laissez against a real SPIRE server and agent. Needs Docker.
test-spire:
	./test/spire/run.sh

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
	go test -run '^$$' -fuzz '^FuzzParseJWTBundle$$' -fuzztime $(FUZZTIME) ./internal/identity
	go test -run '^$$' -fuzz '^FuzzParseDecision$$' -fuzztime $(FUZZTIME) ./internal/pdp
	go test -run '^$$' -fuzz '^FuzzSSHHostname$$' -fuzztime $(FUZZTIME) ./internal/launch
	go test -run '^$$' -fuzz '^FuzzGitVersion$$' -fuzztime $(FUZZTIME) ./internal/launch

# Fake GitHub on loopback, laissez in front, curl as an identified agent.
demo:
	./examples/demo/run.sh

# Re-renders demo/demo-dark.gif and demo/demo-light.gif for the README.
# Needs vhs v0.12.1; see demo/render.sh.
demo-gif:
	demo/render.sh

format:
	gofmt -w .
	go mod tidy

clean:
	go clean
	rm -f $(BINARY_NAME)
