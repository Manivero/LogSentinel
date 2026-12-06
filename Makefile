PYTHON ?= python3
IMAGE  ?= ai-log-analyzer:latest
ARGS   ?= --help

.DEFAULT_GOAL := help

.PHONY: help install install-dev lint format test test-cov test-real-ollama run \
        docker-build docker-up docker-down docker-pull-model clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "} {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

install: ## Install runtime dependencies
	$(PYTHON) -m pip install -r requirements.txt

install-dev: ## Install the package in editable mode with dev dependencies
	$(PYTHON) -m pip install -e ".[dev]"

lint: ## Run ruff (lint + format check) and mypy, exactly as CI does
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m mypy .

format: ## Auto-format the code with ruff
	$(PYTHON) -m ruff format .

test: ## Run the test suite (no coverage)
	$(PYTHON) -m pytest -q --no-cov

test-cov: ## Run the test suite with coverage (fails below 85%)
	$(PYTHON) -m pytest

test-real-ollama: ## Run the opt-in suite against a real `ollama` binary on PATH (private server, toy models)
	$(PYTHON) -m pytest -m real_ollama --no-cov

run: ## Run the CLI; pass arguments with ARGS="analyze logs/auth.log"
	$(PYTHON) main.py $(ARGS)

docker-build: ## Build the Docker image
	docker build -t $(IMAGE) .

docker-up: ## Start the Ollama service in the background
	docker compose up -d ollama

docker-down: ## Stop and remove the Docker Compose services
	docker compose down

docker-pull-model: ## Pull the default model into the Ollama container
	docker compose exec ollama ollama pull qwen2.5:7b

clean: ## Remove build, test, and tool caches from this repository
	rm -rf .mypy_cache .ruff_cache .pytest_cache build dist *.egg-info
	rm -f .coverage coverage.xml
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	@echo "Note: the AI response cache in ~/.ai-log-analyzer is untouched; use 'make run ARGS=cache-clear' to clear it."
