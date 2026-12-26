.PHONY: setup migrate seed run-backend run-frontend test lint security-scan docker-up docker-down

setup:
	python -m venv .venv
	.venv/bin/pip install -r backend/requirements.txt
	cd frontend && npm install

migrate:
	cd backend && alembic upgrade head

seed:
	cd backend && python -m app.core.seed

run-backend:
	cd backend && uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

run-frontend:
	cd frontend && npm run dev

test:
	cd backend && pytest -v
	cd frontend && npm test

lint:
	cd backend && ruff check app tests

security-scan:
	cd backend && bandit -r app -ll

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down
