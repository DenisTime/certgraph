.PHONY: build test lint demo demo-scan demo-down

build:
	go build -o bin/certgraph ./cmd/certgraph

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run ./...

demo:
	hack/demo.sh up

demo-scan:
	hack/demo.sh scan

demo-down:
	hack/demo.sh down
