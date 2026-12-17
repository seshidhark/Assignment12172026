# Secure File Storage System

Submitted by [seshidhark](https://github.com/seshidhark) · [Source repository](https://github.com/seshidhark/pyhto)

Store files locally under a GitHub identity. The Python CLI sends requests to a Flask service on loopback. A browser interface uses the same routes. The server encrypts file contents before writing them to the storage directory. The file password is separate from your GitHub credentials.

## Quick start

Use Python 3.11 and a virtual environment, or Docker Compose v2. Run commands from the repository root. For an isolated test run without GitHub credentials, skip to **Validation**.

1. In GitHub Settings → Developer settings → OAuth Apps, register an app with homepage `http://127.0.0.1:5000` and callback `http://127.0.0.1:5000/auth/callback`. Generate a client secret.
2. Copy `.env.example` to `.env` without replacing an existing configuration. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET from the registration. Set FLASK_APP_URL to the homepage. Generate a separate SECRET_KEY with `python -c "import secrets; print(secrets.token_hex(32))"`. Keep these values private and out of Git.
3. Start the service using one option below. Open the homepage and sign in with GitHub. Use the same host throughout the login flow.

### Windows PowerShell

```powershell
py -3.11 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe run.py
```

### Bash

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python run.py
```

### Docker

```sh
docker compose -f docker-compose.yaml up --build
```

The local Compose service mounts app/upload_files and logs from the host. Keep both writable by the container user. Restrict access to your machine. Check `http://127.0.0.1:5000/healthz` for a JSON status of ok. Stop with Ctrl+C.

## CLI walkthrough

Use a GitHub user token that can read your own profile. One way to obtain an OAuth token is to install GitHub CLI, run `gh auth login --hostname github.com --web` and complete browser authorization. Use an account and token with the minimum permissions available. The service receives the token, so use only a trusted service. Never use the OAuth app client secret as a user token.

If GitHub CLI is unavailable, use an existing GitHub user token from a trusted OAuth flow. In PowerShell 7, replace the first line of the example with `$env:GITHUB_TOKEN = Read-Host 'GitHub user token' -MaskInput`. Never paste a token into the README or a command saved in shell history.

Open a second terminal in the project root. Use the virtual environment above or install requests in your CLI environment. With GitHub CLI signed in, PowerShell users can run the following in a fresh working directory under the project. The example keeps the original separate from the downloaded file.

```powershell
$env:GITHUB_TOKEN = gh auth token --hostname github.com
$python = (Resolve-Path .\venv\Scripts\python.exe).Path
$cli = (Resolve-Path .\misc\command-line_operator.py).Path
$demo = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
Push-Location $demo
try {
    New-Item -ItemType Directory source
    Set-Content source/report.txt 'Example data'
    & $python $cli upload source/report.txt
    & $python $cli list
    & $python $cli retrieve report.txt
    & $python $cli download report.txt
    (Get-FileHash source/report.txt).Hash -eq (Get-FileHash report.txt).Hash
    & $python $cli delete report.txt
    & $python $cli list
} finally {
    Remove-Item Env:GITHUB_TOKEN
    Pop-Location
}
```

Use a test account without an existing report.txt because uploading the same sanitized name replaces its contents. Enter a strong file password at upload and the same password at retrieval. The hash comparison should print True. Download saves to the current directory and refuses to overwrite a local file. Use the exact name returned by upload. There is no password recovery.

### HTTP examples for Bash

Use a disposable report.txt and a fresh destination. These commands keep credentials out of literal command arguments. Bearer requests use no browser cookies or CSRF token. Browser mutations require a CSRF token.

```bash
export GITHUB_TOKEN="$(gh auth token --hostname github.com)"
base=http://127.0.0.1:5000
api() { curl --fail-with-body -sS -H @<(printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN") "$@"; }
read -rs -p 'File password: ' pw
printf %s "$pw" | api -F 'password=<-' -F 'file=@report.txt' "$base/file_upload"
api "$base/file_list"
printf %s "$pw" | api -F 'password=<-' "$base/file_retrieve/report.txt"
api "$base/file_download/report.txt" -o downloaded.txt
cmp report.txt downloaded.txt
api -X DELETE "$base/file_delete/report.txt"
unset pw GITHUB_TOKEN
```

## Architecture and security

- **Identity.** app/oauth.py checks bearer tokens against GitHub's user API. Each worker caches a token digest and profile for five minutes, so revocation may take that long to apply. Browser OAuth stores the numeric ID and login in a signed, HttpOnly, SameSite=Lax session. HTTPS enables secure cookies. Use TLS for any nonlocal deployment.
- **Storage.** app/routes.py separates files by numeric GitHub ID under app/upload_files. Werkzeug sanitizes names. The allowed extensions are txt, md, csv, json, pdf, png, jpg, jpeg, gif, docx and xlsx. Requests including multipart overhead are limited to 16 MiB. Names and sizes are visible to the host.
- **Encryption.** app/encryption.py derives a 256-bit key using scrypt with a random 16-byte salt. AES-GCM uses a fresh 12-byte nonce and authenticates the contents. The format includes a version marker, salt, nonce and authenticated ciphertext. Passwords require at least eight characters.
- **Retrieval.** POST validates the password and stages a wrapped file key under app/download_tickets, bound to the user, filename and browser session or bearer token. GET consumes it once within five minutes and decrypts in memory. Retry retrieval after an interrupted download. Expired tickets are rejected and cleaned during later access. Logout clears the user's tickets. Delete removes the ciphertext and related tickets. Old deployments may have plaintext under app/decrypted_files. Review legacy copies separately before disposal.
- **Audit.** Rotating logs in logs/ssfs.log record authentication, upload, download and deletion events. Restrict access because IDs and filenames appear in logs. Never commit .env, tokens, files or logs.

## Validation

From the VS Code terminal, run the following command. Docker builds the application from current sources, mounts tests read-only and runs pytest followed by Ruff. It uses dummy credentials, temporary test storage and no production data mounts. Package installation requires network access.

```sh
docker compose -f compose.test.yaml run --build --rm tests
```

Alternatively, in an activated virtual environment run the following.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -v tests
python -m ruff check app misc tests run.py
```

The suite checks the Python CLI against a loopback server, browser operations, byte equality, tamper detection, password rejection, session isolation, CSRF, audit logging and download expiry. GitHub responses are simulated. To repeat the live checks, check browser sign-in and logout, run the CLI walkthrough, verify matching hashes and confirm the deleted file disappears. A passing test suite alone does not verify GitHub registration.

## Screenshots

### Browser after GitHub sign-in

The dashboard offers all five file operations. The account header is outside the capture. The [browser report](evidence/live-validation.txt) records the password check, download comparison and logout.

![Authenticated file dashboard with upload, retrieval, download, listing and deletion](evidence/browser.jpg)

### CLI round trip

This excerpt from the [recorded live CLI output](evidence/live-cli-validation.txt) shows the expected rejection of a wrong password, a successful download and two identical SHA-256 hashes. The second download returned 404 because the first download consumed the authorization. After deletion, the file list matched its starting state.

![CLI validation transcript with matching hashes and confirmation of cleanup](evidence/cli.jpg)

### GitHub Actions

[Run 15 on commit 25aef1c](https://github.com/seshidhark/pyhto/actions/runs/50011092557) passed all seven jobs. The workflow published the image to GHCR and verified that the commit tag and `latest` resolved to the same digest. The Deploy job is a placeholder. It does not release the application to a production server.

![Successful GitHub Actions run showing the Python matrix, scans and publication](evidence/actions.jpg)

## Assignment review and results

On 17 December 2026, the browser and CLI both completed the same round trip against the local Docker service. Each run started with a new file, checked that it appeared in the list, retrieved it with the upload password, compared the download with the original, then deleted the test upload. The two runs used different files, so their hashes differ.

| Check | Result | Evidence |
| --- | --- | --- |
| Automated tests | 22 passed in 5.00 seconds on Python 3.11.18. Ruff passed. | [Test run and lint output](evidence/final-validation.txt) |
| Browser | 16 checks passed, including GitHub sign-in, all five file operations, logout and denial of access after logout. | [Browser observations and audit events](evidence/live-validation.txt) |
| CLI | 15 checks passed using a live GitHub bearer token for the same account. The CLI ran inside the application container. | [CLI output and audit events](evidence/live-cli-validation.txt) |

The browser and CLI counts group observed behavior. Only the 22 pytest cases are automated suite totals. The test suite simulates GitHub responses. For the live runs, seshidhark completed the GitHub authorization prompts. The CLI used the OAuth device flow with read:user access.

### What the checks established

- **File integrity.** The browser uploaded 62 bytes and stored 111 bytes with the SFSD1 header. The CLI round trip preserved all 1,024 bytes. In each run the source and download had the same SHA-256 digest.
- **Access control.** The CLI received 201 on upload, 403 for the wrong file password and 200 on successful retrieval. Reusing the download and retrieving after deletion both returned 404. The browser also rejected the wrong password and a second download. Neither run left test uploads behind.
- **Storage and validation.** The suite covers filename sanitization, blocked extensions, short passwords, changed ciphertext and user isolation. The live checks verified the format on disk and the download contents.
- **Logging.** The reports include application events for login, upload, failed decryption, download, deletion and logout. User IDs are redacted. The failed decryptions were deliberate checks.
- **Reproducibility.** The original Docker test command could not find pytest. The test service now mounts the tests and runs pytest as a Python module. The first live CLI checker expected a numeric download status, while the CLI prints "saved". The corrected run checked the bytes, removed the earlier fixture and exited successfully.

| Route | SHA-256 of both input and output |
| --- | --- |
| Browser | 44F4870943E9482EDA2FB3167B04B73CF231407EF076485B739E835CCFB62E16 |
| CLI | 60f4d1a2aa708df02bfd949c36db26d5942174065977fe6d0188c528af8bb3d6 |

The assignment treats Docker and TLS as optional. Docker was used for validation. Local HTTP was used on loopback. Authentication rate limiting and shared file access remain optional enhancements. These results cover the local application and do not establish production readiness or time spent on the assignment.

### Container review

The [first hosted run](https://github.com/seshidhark/pyhto/actions/runs/50008189000) passed the Python 3.10, 3.11 and 3.12 tests, Bandit, pip-audit and the container smoke test. Trivy then flagged 11 high-severity OS package findings and two Python packaging findings. The Dockerfile now installs available distribution and packaging updates during the build. The [local rerun](evidence/container-retest.txt) passed all 22 tests in 4.82 seconds and Ruff passed. The live browser and CLI checks above preceded the image update.

The [second scan](https://github.com/seshidhark/pyhto/actions/runs/50008743891) flagged an older setuptools version bundled with pip. The runtime now removes pip after installation. The separate test target keeps it for pytest and Ruff. The runtime health check passed without pip, and all 22 tests passed again in 4.84 seconds.

[Latest GitHub Actions results](https://github.com/seshidhark/pyhto/actions/workflows/ci.yml?query=branch%3Amain)

## Assumptions and future work

This is a single-host exercise with trusted local storage and a trusted server. Flask may spool incoming multipart data to temporary storage. The service processes bounded files in memory. Back up ciphertext and keep passwords separately. Consider strict rate limits, malware scanning, scheduled ticket cleanup, atomic upload replacement and explicit sharing permissions before expanding deployment. Docker is optional.
