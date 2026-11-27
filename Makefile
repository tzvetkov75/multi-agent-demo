.PHONY: install test test-security eval lint security-scan serve smoke tf-validate

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff

install:
	python3 -m pip install -r requirements-dev.txt

test:
	$(PYTEST) tests/unit tests/security -v

test-security:
	$(PYTEST) tests/security -v

eval:
	$(PYTHON) -m tests.eval.run_evaluation

lint:
	$(RUFF) check app tests main.py

security-scan:
	semgrep --error --config auto app tests main.py
	pip-audit -r requirements.txt

smoke:
	$(PYTHON) main.py --blueprint orbital-pet-hotel

serve:
	$(PYTHON) main.py --serve --host 127.0.0.1 --port 8080

tf-validate:
	terraform -chdir=terraform fmt -check
	terraform -chdir=terraform init -backend=false
	terraform -chdir=terraform validate
