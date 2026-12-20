SHELL := /bin/sh

E2E_DIR := test/e2e
E2E_PROFILE := --profile migration
E2E_COMPOSE := docker compose --project-directory $(E2E_DIR) -f $(E2E_DIR)/compose.yaml --env-file $(E2E_DIR)/.env
E2E_ARTIFACTS := $(E2E_DIR)/artifacts
E2E_EVIDENCE_DIR ?= $(abspath $(E2E_ARTIFACTS))

.PHONY: e2e-up e2e-test e2e-down e2e-logs e2e-clean e2e-check

e2e-up:
	./$(E2E_DIR)/scripts/prepare.sh
	$(E2E_COMPOSE) up -d --build --wait

e2e-test:
	@mkdir -p $(E2E_ARTIFACTS)
	@set -a; . $(E2E_DIR)/.env; set +a; \
	E2E_BASE_URL="https://haven.e2e.internal:28443" \
	E2E_CA="$(abspath $(E2E_DIR)/certs/root.crt)" \
	E2E_ADDR="127.0.0.1:28443" \
	E2E_MIG_ADDR="127.0.0.1:28444" \
	E2E_DID="$$HAVEN_DID" \
	E2E_SERVICE_DID="$$HAVEN_SERVICE_DID" \
	E2E_HANDLE="$$HAVEN_HANDLE" \
	E2E_PASSWORD="$$HAVEN_PASSWORD" \
	E2E_COMPOSE_DIR="$(abspath $(E2E_DIR))" \
	E2E_COMPOSE_FILE="$(abspath $(E2E_DIR)/compose.yaml)" \
	E2E_PROJECT="$$COMPOSE_PROJECT_NAME" \
	E2E_EVIDENCE_DIR="$(E2E_EVIDENCE_DIR)" \
	go test -tags=e2e ./test/e2e -count=1 -v >$(E2E_ARTIFACTS)/e2e-test.log 2>&1; \
	code=$$?; cat $(E2E_ARTIFACTS)/e2e-test.log; exit $$code

e2e-down:
	$(E2E_COMPOSE) $(E2E_PROFILE) down -v --remove-orphans

e2e-logs:
	$(E2E_COMPOSE) $(E2E_PROFILE) logs --no-color

e2e-clean: e2e-down
	rm -rf $(E2E_DIR)/certs $(E2E_DIR)/.env $(E2E_DIR)/runtime $(E2E_ARTIFACTS)

e2e-check:
	@if git ls-files '$(E2E_DIR)' | grep -Eq '(^|/)\.env$$|\.(key|crt|pem|sqlite|db|log)$$|/(runtime|artifacts)/'; then \
		echo "tracked e2e secret or generated artifact:"; \
		git ls-files '$(E2E_DIR)' | grep -E '(^|/)\.env$$|\.(key|crt|pem|sqlite|db|log)$$|/(runtime|artifacts)/'; \
		exit 1; \
	fi
	@echo "e2e tree has no tracked secrets or generated artifacts"
