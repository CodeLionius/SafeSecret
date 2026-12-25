# SafeSecret
A secure, self-destructing secret and file sharing web app inspired by [umputun/secrets](https://github.com/umputun/secrets).

## Features
- Share confidential text or files with a one-time, self-destructing link
- PIN-protected access (5-character PIN)
- Secret text and uploaded file chunks are encrypted with Fernet before being stored in memory
- **Files and secrets are removed from the in-process store after being read or after expiration**
- Modern, mobile-friendly, and accessible web interface
- Clear expiry and usage feedback for recipients
- No files or secrets are ever written to disk by default (RAM-only storage)
- "Back to Home" navigation and improved copy-to-clipboard feedback

## Demo

The app can be deployed to any standard Python environment. For a live demo, see:

👉 [https://safesecret-1.onrender.com](https://safesecret-1.onrender.com)

## Setup & Installation

1. **Clone the repository**
   ```bash
   git clone <your-repo-url>
   cd <your-project-folder>
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Generate a Fernet key** (for encryption)
   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
   Copy the output and set it as an environment variable:
   ```bash
   export FERNET_KEY='your-generated-key'
   ```

4. **Set application secrets**
   ```bash
   export SECRET_KEY='a-long-random-session-signing-key'
   export APP_ENV=production
   ```

5. **Run locally**
   ```bash
   python3 app.py
   ```
   The app will be available at [http://127.0.0.1:5000](http://127.0.0.1:5000)

## Production Deployment

Set stable `SECRET_KEY` and `FERNET_KEY` values and set `APP_ENV=production`.
Set `PUBLIC_BASE_URL` to the canonical HTTPS origin used in shared links. The
application rejects other request hosts in production:

```bash
export PUBLIC_BASE_URL='https://your-domain.example'
```

Terminate HTTPS at a trusted proxy and run the app with a production WSGI server:

```bash
gunicorn --workers 1 --bind 0.0.0.0:8000 app:app
```

### Render

The repository includes a [`render.yaml`](./render.yaml) blueprint. Generate the
Fernet key locally before creating or updating the Render service:

```bash
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

In the Render Dashboard, set the following environment variables:

```text
APP_ENV=production
PUBLIC_BASE_URL=https://safesecret-1.onrender.com
SECRET_KEY=<a-long-random-session-signing-key>
FERNET_KEY=<the-generated-Fernet-key>
```

Use the exact HTTPS hostname for `PUBLIC_BASE_URL`. Keep `FERNET_KEY` unchanged
after deployment because it is required to decrypt secrets already stored in
memory. Secrets are lost whenever the Render instance restarts.

When a Render deployment does not yet provide `SECRET_KEY` or `FERNET_KEY`, the
app generates process-local fallback keys so it can start. These fallbacks are
not stable across restarts and must not replace the stable environment variables
above for an established deployment.

The current secret store is memory-only and process-local; use one worker and
expect secrets to be lost on restart. Do not set `STORAGE_MODE` to a disk mode.
For multi-worker rate limiting, configure `RATELIMIT_STORAGE_URI` to a shared
backend such as Redis; this alone does not make secret storage multi-worker safe.
The store reserves up to 64 MiB of active secret content and 256 active entries;
new secrets and uploads are rejected temporarily when either limit is reached.
Secret creation is limited to 10 POST requests per hour per client, while chunk
uploads allow 120 requests per minute. Ordinary page reads are not rate limited.

## Usage
- Go to the home page, enter your secret and/or upload files, choose expiration, and set a 5-character PIN.
- Share the generated link with your recipient.
- The recipient must enter the correct PIN to view or download the secret/files.
- **Secrets and files are removed after being read once or after expiration, whichever comes first.**
- File chunks are encrypted in memory and discarded when the secret is consumed or expires.

## Running Tests

1. Make sure you have `pytest` installed:
   ```bash
   pip install pytest
   ```
2. Run the backend tests:
   ```bash
   pytest test_app.py
   ```
3. (Optional) Run UI tests with Playwright:
   ```bash
   pytest test_ui_playwright.py
   ```

## Security Notes
- **Encryption:** Secret text and uploaded file chunks are Fernet-encrypted before storage. Keep `FERNET_KEY` secret and stable; losing it makes stored content unrecoverable.
- **No persistent storage:** By default, secrets and files are only stored in memory and are lost if the server restarts.
- **No logging of secrets or PINs.**
- Secret consumption is atomic only within one app process; do not run multiple workers against this in-memory store.
- **Always use HTTPS in production.**
- **Downloads:** Files are released only after PIN verification, through single-use, unguessable download tokens.
- **CSRF:** State-changing requests require a session-bound CSRF token.
- **Third-party assets:** Bootstrap CSS is pinned to a version and protected with Subresource Integrity; JavaScript and fonts are served locally or use system fonts.

## Housekeeping
- Unused HTML and screenshot files in the project root can be deleted if not needed for documentation or testing.
- All actual templates are in the `templates/` directory.

## Credits & Inspiration
- Built with Flask, Bootstrap, and cryptography

---

Feel free to contribute or suggest improvements! 