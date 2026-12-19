# Q-SLIMS. no make? `cd go && air` does the same as `make dev`.
GO_DIR := go

.PHONY: dev mock mock-lite test vet build lite clean

dev:            ## hot-reloading mock TUI (needs air)
	cd $(GO_DIR) && air

mock:           ## run the mock once
	cd $(GO_DIR) && go run ./cmd/qslims-mock

mock-lite:
	cd $(GO_DIR) && go run ./cmd/qslims-mock -lite

test:
	cd $(GO_DIR) && go test ./...

vet:
	cd $(GO_DIR) && go vet ./...

build:
	cd $(GO_DIR) && go build -o ../bin/ ./cmd/...

lite:
	cd $(GO_DIR) && go build -tags lite -ldflags="-s -w" -o ../bin/lite/ ./cmd/...

clean:
	rm -rf bin $(GO_DIR)/tmp
