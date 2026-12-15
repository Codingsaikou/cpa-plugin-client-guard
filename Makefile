AGENT_NAME := client-guard-agent
CP_NAME := guard-control-plane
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

AGENT_BIN := $(OUT_DIR)/$(AGENT_NAME).$(PLUGIN_EXT)
CP_BIN := $(OUT_DIR)/$(CP_NAME)

.PHONY: ui-install ui build-agent build-control-plane build all install test fmt clean

ui-install:
	cd web && npm ci

ui:
	cd web && npm run typecheck && npm run build

build-agent:
	mkdir -p $(OUT_DIR)
	CGO_ENABLED=1 GOARCH=$(GOARCH) GOAMD64=$(GOAMD64) GOARM64=$(GOARM64) CGO_CFLAGS="$(strip $(GO_PLUGIN_CGO_CFLAGS) $(CGO_CFLAGS))" go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o $(AGENT_BIN) ./cmd/agent
	rm -f $(OUT_DIR)/$(AGENT_NAME).h

build-control-plane:
	mkdir -p $(OUT_DIR)
	CGO_ENABLED=0 GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o $(CP_BIN) ./cmd/control-plane

build: build-agent build-control-plane

all: ui build

install: build-agent
	mkdir -p $(CPA_PLUGINS_DIR)
	cp $(AGENT_BIN) $(CPA_PLUGINS_DIR)/$(AGENT_NAME).$(PLUGIN_EXT)

test:
	go vet ./...
	go test -v -race ./...

fmt:
	gofmt -w .

clean:
	rm -rf $(OUT_DIR)
