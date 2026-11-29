# mangwon build helpers. Everything is pure Go (CGO_ENABLED=0), so every target
# cross-compiles from any machine.

VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X github.com/D0HY30N/mangwon/internal/version.Version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: build test race live lint cross burp clean

build: ## build ./bin/mangwon for this machine
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/mangwon ./cmd/mangwon

test: ## offline unit and integration tests
	go test ./...

race: ## tests with the race detector
	go test -race ./...

live: ## tests that query real crt.sh, subfinder sources, DNS and example.com
	ASM_LIVE=1 go test -run TestLive -v ./...

lint: ## formatting and vet
	@test -z "$$(gofmt -l .)" || (echo "not gofmt-ed:"; gofmt -l .; exit 1)
	go vet ./...

cross: ## release binaries for every platform into ./dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' -o dist/mangwon-$$os-$$arch$$ext ./cmd/mangwon || exit 1; \
	done

burp: ## test and build the Burp extension into burp/build/libs/mangwon-burp.jar (needs Java 17+)
	cd burp && ./gradlew test jar --console=plain

clean: ## delete build output
	rm -rf bin dist
