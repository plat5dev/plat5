.PHONY: test test-go test-rust lint fixtures

GO_MODULES := . internal/svc services/control-plane services/identity services/audit

test: test-go test-rust

test-go:
	@for mod in $(GO_MODULES); do \
		echo "==> go test -race ($$mod)"; \
		(cd $$mod && go test -race -count=1 ./...) || exit 1; \
	done

test-rust:
	@echo "==> cargo test (services/gateway)"
	cd services/gateway && cargo test

lint:
	@for mod in $(GO_MODULES); do \
		echo "==> go vet ($$mod)"; \
		(cd $$mod && go vet ./...) || exit 1; \
	done
	@if command -v golangci-lint >/dev/null 2>&1; then \
		for mod in $(GO_MODULES); do \
			echo "==> golangci-lint ($$mod)"; \
			(cd $$mod && golangci-lint run ./...) || exit 1; \
		done; \
	fi
	@echo "==> cargo fmt + clippy (services/gateway)"
	cd services/gateway && cargo fmt --check && cargo clippy --all-targets -- -D warnings

fixtures:
	@echo "==> regenerating control-plane catalog fixtures"
	cd services/control-plane && UPDATE_FIXTURES=1 go test -run TestCatalogFixtures .
