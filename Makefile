.PHONY: check check-lint check-tests check-js

TEST_ARGS ?=

check: check-lint check-tests check-js

check-lint:
	uv run ruff check src tests

check-tests:
	uv run pytest -q $(TEST_ARGS)

check-js:
	node --test tests/js/core.test.mjs
