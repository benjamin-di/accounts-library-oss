.PHONY: check check-lint check-tests check-js

TEST_ARGS ?=

check: check-lint check-tests check-js

check-lint:
	uv run ruff check src tests

check-tests:
	uv run pytest -n auto --dist worksteal -q $(TEST_ARGS)

check-js:
	node --test tests/js/*.test.mjs
