PLUGIN_NAME := client-guard
OUT_DIR := ./dist
CPA_PLUGINS_DIR ?= ../CLIProxyAPI/plugins

UNAME_S := $(shell uname -s)
GOARCH ?= $(strip $(shell go env GOARCH))
GOAMD64 ?= v1
GOARM64 ?= v8.0

ifeq ($(GOARCH),amd64)
GO_PLUGIN_CGO_CFLAGS ?= -march=x86-64
else ifeq ($(GOARCH),arm64)
GO_PLUGIN_CGO_CFLAGS ?= -march=armv8-a
endif

ifeq ($(OS),Windows_NT)
PLUGIN_EXT := dll
else ifeq ($(UNAME_S),Darwin)
PLUGIN_EXT := dylib
else
PLUGIN_EXT := so
endif

OUT_BIN := $(OUT_DIR)/$(PLUGIN_NAME).$(PLUGIN_EXT)

.PHONY: ui-install ui build all install test fmt clean

ui-install:
	cd web && npm ci

ui:
	cd web && npm run typecheck && npm run build

build:
	mkdir -p $(OUT_DIR)
	CGO_ENABLED=1 GOARCH=$(GOARCH) GOAMD64=$(GOAMD64) GOARM64=$(GOARM64) CGO_CFLAGS="$(strip $(GO_PLUGIN_CGO_CFLAGS) $(CGO_CFLAGS))" go build -buildmode=c-shared -o $(OUT_BIN) ./cmd/plugin
	rm -f $(OUT_DIR)/$(PLUGIN_NAME).h

all: ui build

install: build
	mkdir -p $(CPA_PLUGINS_DIR)
	cp $(OUT_BIN) $(CPA_PLUGINS_DIR)/$(PLUGIN_NAME).$(PLUGIN_EXT)

test:
	go vet ./...
	go test -v -race ./...

fmt:
	gofmt -w .

clean:
	rm -rf $(OUT_DIR)
