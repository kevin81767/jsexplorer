# JsExplorer 🔍

A lightweight command-line tool for scanning remote JavaScript files for hardcoded secrets, credentials, and API keys. Built for security researchers, bug bounty hunters, and developers auditing their own codebases.

> ⚠️ **Legal Notice:** Only use this tool against JavaScript files you own or have **explicit written permission** to test. Unauthorized scanning of third-party assets may violate computer fraud laws and platform terms of service.

---

## Features

- 🔑 **Secret & Credential Detection** — 30+ patterns covering AWS, Google, Stripe, GitHub, Slack, Discord, Twilio, database connection strings, JWT tokens, private keys, and more
- 🎲 **High-Entropy String Detection** *(opt-in)* — Uses Shannon entropy analysis to catch unknown or custom secrets that don't match any known pattern
- 🌐 **Endpoint & URL Mapper** *(opt-in)* — Extracts every API endpoint and URL from the JS file and breaks down its query parameters into a readable key→value map
- 🚦 **Severity Ratings** — Every finding is rated `CRITICAL`, `HIGH`, or `MEDIUM` so you know what to prioritize
- 📄 **JSON & Text Output** — Human-readable terminal output with optional JSON export for piping into other tools
- ⏱️ **Rate Limiting** — Configurable delay between requests so you don't hammer servers
- 🐍 **Zero Dependencies** — Pure Python standard library, no `pip install` needed

---

## Installation

No installation required. Just clone or download the script and run it with Python 3.8+.

```bash
git clone https://github.com/yourname/jsexplorer.git
cd jsexplorer
```

---

## Usage

```bash
python script.py FILE [options]
```

### Arguments

| Argument | Description |
|---|---|
| `FILE` | Path to a `.txt` file containing JS URLs, one per line |

### Options

| Flag | Description |
|---|---|
| `--entropy` | Enable high-entropy string detection |
| `--entropy-threshold N` | Set entropy sensitivity (default: `3.5`, higher = less noise) |
| `--endpoints` | Enable endpoint/URL mapping with query parameter breakdown |
| `--output FILE`, `-o FILE` | Save results to a JSON file |
| `--format FORMAT` | Output format: `text`, `json`, or `both` (default: `both`) |
| `--delay SECONDS` | Delay between HTTP requests (default: `0.5`) |
| `--timeout SECONDS` | HTTP request timeout (default: `10`) |
| `-h`, `--help` | Show help message and exit |

---

## Examples

**Basic scan — secrets and credentials only (default):**
```bash
python script.py urls.txt
```

**Secrets + entropy analysis to catch unknown secrets:**
```bash
python script.py urls.txt --entropy
```

**Secrets + map all endpoints and their query parameters:**
```bash
python script.py urls.txt --endpoints
```

**Full scan — everything enabled, export results to JSON:**
```bash
python script.py urls.txt --entropy --endpoints --output report.json
```

**JSON-only output (for piping into other tools):**
```bash
python script.py urls.txt --format json | jq '.[] | .secrets'
```

**Slow down requests to be polite to servers:**
```bash
python script.py urls.txt --delay 1.5
```

---

## Input File Format

Create a plain `.txt` file with one JavaScript URL per line. Lines starting with `#` are treated as comments and ignored.

```
# Production bundle
https://example.com/static/js/main.chunk.js
https://example.com/static/js/vendor.bundle.js

# CDN assets
https://cdn.example.com/app.min.js
```

---

## What Gets Detected

### Secret Patterns (always active)

| Category | Examples |
|---|---|
| **AWS** | Access Key IDs (`AKIA…`), Secret Access Keys |
| **Google / GCP** | API Keys (`AIza…`), OAuth Client IDs, Service Accounts, Firebase URLs |
| **Payment** | Stripe live/test keys, Square tokens, PayPal Braintree tokens |
| **Version Control** | GitHub classic PATs, fine-grained PATs, OAuth tokens; GitLab tokens; npm tokens |
| **Messaging** | Slack bot/app tokens & webhooks, Discord bot tokens & webhooks, Telegram bot tokens |
| **Email** | SendGrid API keys, Mailgun API keys |
| **Auth** | JWT tokens, Bearer tokens, Basic Auth embedded in URLs |
| **Databases** | MongoDB, PostgreSQL, MySQL, Redis connection strings |
| **Generic** | Hardcoded `password=`, `secret=`, `api_key=`, `token=` assignments |
| **Crypto** | RSA, EC, OpenSSH, DSA private key blocks |

### High-Entropy Strings `--entropy`

Strings that look "too random" to be regular values are flagged using Shannon entropy — the same technique used by tools like [truffleHog](https://github.com/trufflesecurity/trufflehog). Useful for catching custom API keys, signing secrets, or encryption keys that don't match a known pattern.

### Endpoint Mapper `--endpoints`

Extracts all URLs and relative API paths (e.g. `/api/`, `/v1/`, `/auth/`, `/graphql`) from the JS file and outputs them with a full breakdown of query parameters:

```
/api/v2/users?role=admin&limit=50
  ├─ role: admin
  └─ limit: 50
```

---

## Output

### Terminal (text)

Findings are printed with colour-coded severity labels:

```
──────────────────────────────────────────────────────────────────────
  📄  https://example.com/static/js/main.chunk.js
──────────────────────────────────────────────────────────────────────

  🔑  SECRETS / CREDENTIALS  (2 found)

  [CRITICAL]  AWS Access Key ID
            Line    : 142
            Match   : AKIAIOSFODNN7EXAMPLE
            Context : const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

  [HIGH    ]  Hardcoded Password
            Line    : 89
            Context : password: "supersecret123"
```

### JSON `--output report.json`

```json
[
  {
    "url": "https://example.com/static/js/main.chunk.js",
    "secrets": [
      {
        "type": "AWS Access Key ID",
        "severity": "CRITICAL",
        "match": "AKIAIOSFODNN7EXAMPLE",
        "line": 142,
        "context": "const AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\";"
      }
    ],
    "high_entropy_strings": [],
    "endpoints": []
  }
]
```

---

## Requirements

- Python **3.8** or higher
- No third-party packages — uses only the standard library

---

## Responsible Use

JsExplorer is intended for:

- Auditing **your own** web applications and JavaScript bundles
- **Authorized** bug bounty and penetration testing engagements
- Developer security reviews and CI/CD pipeline checks

It is **not** intended for unauthorized access to systems or data. The author is not responsible for misuse of this tool.

---

## License

MIT License — see `LICENSE` for details.
