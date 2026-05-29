.PHONY: dev prod down logs migrate test lint shell worker-status clean help

# Variables
COMPOSE_BASE := docker-compose -f infra/docker-compose.yml
COMPOSE_DEV  := $(COMPOSE_BASE) -f infra/docker-compose.dev.yml

# ──────────────────────────────────────────────
# Desarrollo
# ──────────────────────────────────────────────

## Levantar el stack completo en modo desarrollo (hot-reload)
dev:
	$(COMPOSE_DEV) up --build

## Levantar en desarrollo en background
dev-d:
	$(COMPOSE_DEV) up --build -d

# ──────────────────────────────────────────────
# Produccion
# ──────────────────────────────────────────────

## Levantar el stack completo en modo produccion (detached)
prod:
	$(COMPOSE_BASE) up -d --build

## Rebuild y redeploy solo el backend
deploy-backend:
	$(COMPOSE_BASE) up -d --build --no-deps backend worker-sast worker-remediation celery-beat

# ──────────────────────────────────────────────
# Control del stack
# ──────────────────────────────────────────────

## Bajar todos los servicios
down:
	$(COMPOSE_BASE) down

## Bajar servicios y borrar volumenes (CUIDADO: borra datos de Postgres y Redis)
down-v:
	$(COMPOSE_BASE) down -v

## Ver logs en tiempo real del backend y workers
logs:
	$(COMPOSE_BASE) logs -f backend worker-sast worker-remediation

## Ver logs de todos los servicios
logs-all:
	$(COMPOSE_BASE) logs -f

# ──────────────────────────────────────────────
# Base de datos
# ──────────────────────────────────────────────

## Ejecutar migraciones de Alembic
migrate:
	$(COMPOSE_BASE) exec backend alembic upgrade head

## Crear nueva migracion (uso: make migration MSG="add users table")
migration:
	$(COMPOSE_BASE) exec backend alembic revision --autogenerate -m "$(MSG)"

## Ver estado actual de migraciones
migrate-status:
	$(COMPOSE_BASE) exec backend alembic current

# ──────────────────────────────────────────────
# Testing y calidad
# ──────────────────────────────────────────────

## Ejecutar tests con cobertura
test:
	cd backend && python -m pytest --cov=app --cov-report=term-missing -v

## Ejecutar tests rapidos (sin coverage)
test-fast:
	cd backend && python -m pytest -x -q

## Linting: ruff + black
lint:
	cd backend && ruff check app && black --check app

## Fix automatico de lint
lint-fix:
	cd backend && ruff check app --fix && black app

## Type checking
typecheck:
	cd backend && mypy app --ignore-missing-imports

# ──────────────────────────────────────────────
# Utilidades
# ──────────────────────────────────────────────

## Abrir shell en el contenedor del backend
shell:
	$(COMPOSE_BASE) exec backend bash

## Ver tareas activas en los workers
worker-status:
	$(COMPOSE_BASE) exec worker-sast celery -A app.workers.celery_app inspect active

## Ver workers registrados
worker-inspect:
	$(COMPOSE_BASE) exec worker-sast celery -A app.workers.celery_app inspect registered

## Purgar todas las colas de Celery (CUIDADO: descarta tareas pendientes)
worker-purge:
	$(COMPOSE_BASE) exec worker-sast celery -A app.workers.celery_app purge

## Ver estado del cluster Celery
worker-ping:
	$(COMPOSE_BASE) exec worker-sast celery -A app.workers.celery_app inspect ping

## Limpiar artefactos locales
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".mypy_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".ruff_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name ".coverage" -delete 2>/dev/null || true
	@echo "Limpieza completada."

# ──────────────────────────────────────────────
# Ayuda
# ──────────────────────────────────────────────

## Mostrar este mensaje de ayuda
help:
	@echo ""
	@echo "SecureGuard — comandos disponibles:"
	@echo ""
	@grep -E '^## ' Makefile | sed 's/## /  /'
	@echo ""
