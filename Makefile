PYTHON ?= python3

.PHONY: test lint build smoke

test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests

lint:
	$(PYTHON) -m py_compile src/agent_secret_sentinel/*.py tests/test_cli.py

build: lint

smoke:
	PYTHONPATH=src $(PYTHON) -m agent_secret_sentinel examples/safe.diff
	@set +e; PYTHONPATH=src $(PYTHON) -m agent_secret_sentinel examples/leaky.diff --format json > /tmp/agent-secret-sentinel-leaky.json; code=$$?; test $$code -eq 1
