.PHONY: install lint test security run docker
install:  ; pip install -r requirements-dev.txt
lint:     ; ruff check .
test:     ; pytest -q
security: ; bandit -r app -ll && pip-audit -r requirements.txt
run:      ; python run.py
docker:   ; docker compose up --build
