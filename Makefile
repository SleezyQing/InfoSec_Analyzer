.PHONY: help setup dev test lint security clean docker-build docker-up migrate format

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

setup: ## First-run setup (creates .env, venv, installs deps, inits DB)
	bash scripts/setup.sh

dev: ## Run development server
	python app.py

test: ## Run test suite
	python -m pytest tests/ -v --tb=short

test-coverage: ## Run tests with coverage report
	python -m pytest tests/ -v --tb=short --cov=. --cov-report=term-missing

lint: ## Run linter (bandit SAST)
	bandit -r . -c .bandit -f json -o bandit-report.json 2>/dev/null || true
	bandit -r . -c .bandit -q || echo "Bandit: issues found (see bandit-report.json)"

security: lint ## Run all security checks
	pip install safety -q && safety check -r requirements.txt --full-report || true

clean: ## Remove caches, logs, and build artifacts
	rm -rf __pycache__ .pytest_cache instance/app.db logs/*.log
	rm -rf *.egg-info .coverage bandit-report.json htmlcov
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete

docker-build: ## Build Docker images
	docker compose build

docker-up: ## Start full stack (PostgreSQL + Redis + App + Nginx)
	docker compose up -d

docker-down: ## Stop full stack
	docker compose down

docker-logs: ## View Docker logs
	docker compose logs -f

migrate: ## Run database migrations (if using Flask-Migrate)
	flask db upgrade

format: ## Format Python code with autopep8
	autopep8 --in-place --recursive --max-line-length=100 .

check: lint test ## Run all checks (lint + tests)

prod-check: ## Pre-deployment checklist
	@echo "=== Pre-Deployment Checklist ==="
	@echo "[ ] FLASK_ENV=production in .env"
	@echo "[ ] SESSION_COOKIE_SECURE=true"
	@echo "[ ] SECRET_KEY and JWT_SECRET_KEY are 64-byte random hex"
	@echo "[ ] DATABASE_URL points to PostgreSQL"
	@echo "[ ] REDIS_URL configured for rate limiting"
	@echo "[ ] CORS_ORIGINS set to production domain"
	@echo "[ ] ADMIN_PASSWORD changed from default"
	@echo "[ ] HEALTH_CHECK_TOKEN changed from default"
	@echo "[ ] DOMAIN set to production domain"
	@echo "[ ] SSL/TLS certificates configured (certbot or nginx)"
	@echo "[ ] Sentry DSN configured (optional)"
