# Q-SLIMS. no make? `cd go && air` does the same as `make dev`.
GO_DIR := go

.PHONY: dev mock mock-lite test vet build altar-pi lite clean

dev:            ## hot-reloading mock TUI (needs air)
	cd $(GO_DIR) && air

mock:           ## run the mock once
	cd $(GO_DIR) && go run ./cmd/qslims-mock -dev

mock-lite:
	cd $(GO_DIR) && go run ./cmd/qslims-mock -lite -dev

test:
	cd $(GO_DIR) && go test ./...

vet:
	cd $(GO_DIR) && go vet ./...

build:
	cd $(GO_DIR) && go build -o ../bin/ ./cmd/...

# the Altar for an airgapped Raspberry Pi (arm64), static, no cgo
altar-pi:
	cd $(GO_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ../bin/pi/qslims-altar ./cmd/qslims-altar

lite:
	cd $(GO_DIR) && go build -tags lite -ldflags="-s -w" -o ../bin/lite/ ./cmd/...

clean:
	rm -rf bin $(GO_DIR)/tmp

esp-vm:
	scripts/esp_vm --show
