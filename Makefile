SHELL := /bin/sh
APP_NAME := esim-managerd
MODULE_DIR := module
DIST_DIR := dist
BIN_STAGE := $(DIST_DIR)/bin

VERSION := $(shell sed -n 's/^version=//p' $(MODULE_DIR)/module.prop 2>/dev/null | head -n 1)
ifeq ($(VERSION),)
VERSION := v0.1.0
endif

ZIP_PATH := $(DIST_DIR)/esim-manager-$(VERSION)-universal.zip
GO ?= go
GO_BUILD_FLAGS := -trimpath -tags netgo -ldflags="-s -w -X main.Version=$(VERSION)"
CMD_ENTRY := cmd/esim-managerd/main.go

.PHONY: all build build-all-arch build-web test lint-sh package clean

all: build

build:
	@if [ -f "$(CMD_ENTRY)" ]; then \
		mkdir -p "$(DIST_DIR)"; \
		CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o "$(DIST_DIR)/$(APP_NAME)" ./cmd/esim-managerd; \
		printf 'Built host binary: %s/%s\n' "$(DIST_DIR)" "$(APP_NAME)"; \
	else \
		$(GO) build ./internal/...; \
		printf '[M1] Built ./internal/... (cmd/esim-managerd not present yet)\n'; \
	fi

build-all-arch:
	@if [ -f "$(CMD_ENTRY)" ]; then \
		mkdir -p "$(BIN_STAGE)/arm64-v8a" "$(BIN_STAGE)/armeabi-v7a" "$(BIN_STAGE)/x86_64" "$(BIN_STAGE)/x86"; \
		GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o "$(BIN_STAGE)/arm64-v8a/$(APP_NAME)" ./cmd/esim-managerd; \
		GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o "$(BIN_STAGE)/armeabi-v7a/$(APP_NAME)" ./cmd/esim-managerd; \
		GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o "$(BIN_STAGE)/x86_64/$(APP_NAME)" ./cmd/esim-managerd; \
		GOOS=linux GOARCH=386 CGO_ENABLED=0 $(GO) build $(GO_BUILD_FLAGS) -o "$(BIN_STAGE)/x86/$(APP_NAME)" ./cmd/esim-managerd; \
		file "$(BIN_STAGE)/arm64-v8a/$(APP_NAME)" "$(BIN_STAGE)/armeabi-v7a/$(APP_NAME)" "$(BIN_STAGE)/x86_64/$(APP_NAME)" "$(BIN_STAGE)/x86/$(APP_NAME)"; \
	else \
		GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -tags netgo ./internal/...; \
		GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 $(GO) build -tags netgo ./internal/...; \
		GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -tags netgo ./internal/...; \
		GOOS=linux GOARCH=386 CGO_ENABLED=0 $(GO) build -tags netgo ./internal/...; \
		printf '[M1] Cross-compilation verified for arm64, arm(v7), amd64, 386 on ./internal/...\n'; \
	fi

build-web:
	@sh scripts/build_web.sh

test:
	$(GO) test ./...

lint-sh:
	@dash -n \
		$(MODULE_DIR)/META-INF/com/google/android/update-binary \
		$(MODULE_DIR)/*.sh \
		scripts/*.sh
	@sh scripts/validate_module.sh --template

package:
	@if [ -f "$(CMD_ENTRY)" ]; then \
		$(MAKE) build-all-arch build-web; \
		sh scripts/package_module.sh --out "$(ZIP_PATH)"; \
		sh scripts/validate_module.sh --zip "$(ZIP_PATH)"; \
	else \
		printf '[M1] cmd/esim-managerd not present yet; running template validation (not emitting incomplete dist/esim-manager-*.zip)\n'; \
		sh scripts/validate_module.sh --template; \
	fi

clean:
	rm -rf "$(DIST_DIR)"
