# Secure File Storage System (Flask)

Setup
1. Create a GitHub OAuth App (Settings > Developer settings > OAuth Apps).
   Callback URL: http://127.0.0.1:5000/auth/callback
2. cp .env.example .env and fill SECRET_KEY, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET
3. python -m venv venv && source venv/bin/activate && pip install -r requirements.txt
4. python run.py  ->  http://127.0.0.1:5000
   (or: docker compose up --build)
5. Optional self-check: python test_smoke.py

CLI: export GITHUB_TOKEN=<token>; python misc/command-line_operator.py upload file.txt
