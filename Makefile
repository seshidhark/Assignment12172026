.PHONY: docker-test install lint test security run docker
install:  ; pip install -r requirements-dev.txt
lint:     ; ruff check .
test:     ; python -m pytest -q
security: ; bandit -r app -ll && pip-audit -r requirements.txt
run:      ; python run.py
docker:   ; docker compose up --build

docker-test:
	docker compose -f compose.test.yaml run --build --rm tests
