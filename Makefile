GO ?= go

.PHONY: build test vet

build:
	$(GO) build -o bin/rootgated ./cmd/rootgated
	$(GO) build -o bin/rootgate ./cmd/rootgate

vet:
	$(GO) vet ./...

test:
	$(GO) test -race ./...
	python3 -m unittest discover -s desk
	python3 -m unittest discover -s hooks
