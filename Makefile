APP := redprobe
VERSION ?= 1.0.0
BUILD_DIR := dist
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN_AMD64 := $(BUILD_DIR)/$(APP)-linux-amd64
BIN_ARM64 := $(BUILD_DIR)/$(APP)-linux-arm64

.PHONY: all test lint build-linux build-amd64 build-arm64 clean

all: test lint build-linux

test:
	go test -race -v ./...

lint:
	golangci-lint run ./...

build-linux: build-amd64 build-arm64

build-amd64:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_AMD64) ./cmd/redprobe

build-arm64:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_ARM64) ./cmd/redprobe

clean:
	@test -n "$(BUILD_DIR)" && test "$(BUILD_DIR)" != "/" && test "$(BUILD_DIR)" != "."
	rm -f $(BIN_AMD64) $(BIN_ARM64)
