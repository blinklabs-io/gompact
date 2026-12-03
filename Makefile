.PHONY: format golines lint mod-tidy nilaway test test-cover vet

mod-tidy:
	@go mod tidy

format:
	@go fmt ./...

golines:
	@golines -w --ignore-generated --chain-split-dots --max-len=80 --reformat-tags .

test:
	@go test -v -race ./...

test-cover:
	@go test -race -coverprofile=coverage.out -covermode=atomic ./...

vet:
	@go vet ./...

lint:
	@golangci-lint run ./...

nilaway:
	@go run go.uber.org/nilaway/cmd/nilaway@ad240b12fb4c370017eb413f0388c71f3be8722c -include-pkgs=github.com/blinklabs-io/gompact ./...
