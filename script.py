#!/usr/bin/env python3
"""
js_secret_scanner.py
Usage: python js_secret_scanner.py urls.txt [--output results.json] [--format text|json|both]

Scans remote JavaScript files for:
  - Hardcoded API keys (AWS, Google, Stripe, Twilio, GitHub, etc.)
  - Hardcoded credentials (passwords, tokens, secrets)
  - JWT tokens
  - Private keys (RSA/EC/PEM)
  - High-entropy strings (likely random secrets)
  - Endpoints / URLs with their query parameters mapped
"""

import sys
import re
import math
import json
import time
import argparse
import urllib.request
import urllib.error
from collections import defaultdict
from urllib.parse import urlparse, parse_qs

# ─────────────────────────────────────────────
#  COLOUR HELPERS
# ─────────────────────────────────────────────
RESET  = "\033[0m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
BOLD   = "\033[1m"
DIM    = "\033[2m"

def c(text, color): return f"{color}{text}{RESET}"

# ─────────────────────────────────────────────
#  REGEX PATTERNS  (name → (pattern, severity))
# ─────────────────────────────────────────────
PATTERNS = [
    # ── Cloud / Infrastructure ──────────────────────────────────────────
    ("AWS Access Key ID",       r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",                       "CRITICAL"),
    ("AWS Secret Access Key",   r"(?i)aws(.{0,20})secret(.{0,20})['\"]([A-Za-z0-9/+=]{40})['\"]",                     "CRITICAL"),
    ("Google API Key",          r"AIza[0-9A-Za-z\-_]{35}",                                                            "HIGH"),
    ("Google OAuth Client",     r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",                             "HIGH"),
    ("Firebase URL",            r"https://[a-z0-9-]+\.firebaseio\.com",                                               "MEDIUM"),
    ("GCP Service Account",     r"\"type\":\s*\"service_account\"",                                                   "HIGH"),

    # ── Payment ─────────────────────────────────────────────────────────
    ("Stripe Live Secret Key",  r"sk_live_[0-9a-zA-Z]{24,}",                                                         "CRITICAL"),
    ("Stripe Live Public Key",  r"pk_live_[0-9a-zA-Z]{24,}",                                                         "HIGH"),
    ("Stripe Test Secret Key",  r"sk_test_[0-9a-zA-Z]{24,}",                                                         "MEDIUM"),
    ("PayPal Braintree Token",  r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",                              "CRITICAL"),
    ("Square Access Token",     r"sq0atp-[0-9A-Za-z\-_]{22}",                                                        "CRITICAL"),
    ("Square OAuth Secret",     r"sq0csp-[0-9A-Za-z\-_]{43}",                                                        "CRITICAL"),

    # ── Version Control / Dev Tools ──────────────────────────────────────
    ("GitHub Token (classic)",  r"ghp_[0-9a-zA-Z]{36}",                                                              "CRITICAL"),
    ("GitHub Fine-grained PAT", r"github_pat_[0-9a-zA-Z_]{82}",                                                      "CRITICAL"),
    ("GitHub OAuth",            r"gho_[0-9a-zA-Z]{36}",                                                              "CRITICAL"),
    ("GitLab Token",            r"glpat-[0-9a-zA-Z\-]{20}",                                                          "CRITICAL"),
    ("npm Auth Token",          r"npm_[A-Za-z0-9]{36}",                                                              "HIGH"),

    # ── Messaging / Communication ────────────────────────────────────────
    ("Twilio API Key",          r"SK[0-9a-fA-F]{32}",                                                                "HIGH"),
    ("Twilio Account SID",      r"AC[a-zA-Z0-9]{32}",                                                                "MEDIUM"),
    ("Slack Bot Token",         r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}",                                  "CRITICAL"),
    ("Slack App Token",         r"xapp-[0-9]-[A-Z0-9]{10}-[0-9]{13}-[a-zA-Z0-9]{64}",                               "CRITICAL"),
    ("Slack Webhook",           r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+", "HIGH"),
    ("Discord Bot Token",       r"[\w-]{24}\.[\w-]{6}\.[\w-]{27}",                                                   "CRITICAL"),
    ("Discord Webhook",         r"https://discord(app)?\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+",                   "HIGH"),
    ("Telegram Bot Token",      r"[0-9]{8,10}:[a-zA-Z0-9_-]{35}",                                                   "HIGH"),
    ("SendGrid API Key",        r"SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}",                                     "CRITICAL"),
    ("Mailgun API Key",         r"key-[0-9a-zA-Z]{32}",                                                             "HIGH"),

    # ── Authentication ───────────────────────────────────────────────────
    ("JSON Web Token",          r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",                  "HIGH"),
    ("Basic Auth in URL",       r"https?://[^:@\s]+:[^@\s]+@[^\s]+",                                                "CRITICAL"),
    ("Bearer Token",            r"(?i)(bearer|authorization)['\"\s:]+([a-zA-Z0-9\-_.=]{20,})",                       "HIGH"),

    # ── Database / Connection Strings ────────────────────────────────────
    ("MongoDB Connection",      r"mongodb(\+srv)?://[^\s\"']+",                                                      "CRITICAL"),
    ("PostgreSQL Connection",   r"postgres(ql)?://[^\s\"']+",                                                        "CRITICAL"),
    ("MySQL Connection",        r"mysql://[^\s\"']+",                                                                "CRITICAL"),
    ("Redis Connection",        r"redis://[^\s\"']+",                                                                "HIGH"),

    # ── Generic Secrets ──────────────────────────────────────────────────
    ("Hardcoded Password",
        r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{6,})['\"]",                                               "HIGH"),
    ("Hardcoded Secret",
        r"(?i)(secret|client_secret|app_secret)\s*[:=]\s*['\"]([^'\"]{8,})['\"]",                                   "HIGH"),
    ("Hardcoded API Key (generic)",
        r"(?i)(api_key|apikey|api-key)\s*[:=]\s*['\"]([^'\"]{8,})['\"]",                                            "MEDIUM"),
    ("Hardcoded Token",
        r"(?i)(token|access_token|auth_token|refresh_token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]",                       "MEDIUM"),
    ("Private Key Block",
        r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",                                                     "CRITICAL"),
]

# ─────────────────────────────────────────────
#  ENTROPY ANALYSIS
# ─────────────────────────────────────────────
B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
HEX_CHARS = "1234567890abcdefABCDEF"

def shannon_entropy(data: str, charset: str) -> float:
    if not data:
        return 0.0
    filtered = [c for c in data if c in charset]
    if not filtered:
        return 0.0
    freq = defaultdict(int)
    for ch in filtered:
        freq[ch] += 1
    total = len(filtered)
    return -sum((count / total) * math.log2(count / total) for count in freq.values())

def find_high_entropy_strings(content: str, min_length=20, entropy_threshold=3.5):
    """Extract quoted strings with high Shannon entropy (likely secrets)."""
    findings = []
    # Match single- or double-quoted strings of sufficient length
    for m in re.finditer(r"""['"]([A-Za-z0-9+/=_\-]{""" + str(min_length) + r""",})['"]""", content):
        candidate = m.group(1)
        ent_b64 = shannon_entropy(candidate, B64_CHARS)
        ent_hex = shannon_entropy(candidate, HEX_CHARS)
        ent = max(ent_b64, ent_hex)
        if ent >= entropy_threshold:
            findings.append({
                "value": candidate[:80] + ("…" if len(candidate) > 80 else ""),
                "entropy": round(ent, 3),
                "line": content[:m.start()].count("\n") + 1,
            })
    return findings

# ─────────────────────────────────────────────
#  URL / ENDPOINT MAPPER
# ─────────────────────────────────────────────
URL_RE = re.compile(
    r"""(?i)(https?://[^\s'"`,;)\]}>\\]{10,}|/(?:api|v\d|graphql|rest|auth|oauth|user|account|admin|login|token)[^\s'"`,;)\]}>\\]{0,200})"""
)

def extract_endpoints(content: str):
    seen = set()
    endpoints = []
    for m in URL_RE.finditer(content):
        raw = m.group(1).rstrip(".,;:)")
        if raw in seen:
            continue
        seen.add(raw)
        parsed = urlparse(raw)
        params = parse_qs(parsed.query)
        endpoints.append({
            "url": raw,
            "host": parsed.netloc or "(relative)",
            "path": parsed.path,
            "params": {k: v[0] if len(v) == 1 else v for k, v in params.items()},
            "line": content[:m.start()].count("\n") + 1,
        })
    return endpoints

# ─────────────────────────────────────────────
#  FETCH JS CONTENT
# ─────────────────────────────────────────────
HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; JSSecretScanner/1.0)",
    "Accept": "*/*",
}

def fetch_js(url: str, timeout: int = 10) -> str | None:
    try:
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            charset = "utf-8"
            ct = resp.headers.get("Content-Type", "")
            if "charset=" in ct:
                charset = ct.split("charset=")[-1].strip()
            return resp.read().decode(charset, errors="replace")
    except urllib.error.HTTPError as e:
        print(c(f"  [HTTP {e.code}] {url}", YELLOW))
    except urllib.error.URLError as e:
        print(c(f"  [URL ERROR] {url} — {e.reason}", YELLOW))
    except Exception as e:
        print(c(f"  [ERROR] {url} — {e}", YELLOW))
    return None

# ─────────────────────────────────────────────
#  SCAN A SINGLE JS FILE
# ─────────────────────────────────────────────
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLOR = {
    "CRITICAL": RED + BOLD,
    "HIGH":     RED,
    "MEDIUM":   YELLOW,
    "LOW":      CYAN,
    "INFO":     DIM,
}

def scan_content(content: str):
    secrets = []
    lines = content.splitlines()

    for name, pattern, severity in PATTERNS:
        for m in re.finditer(pattern, content):
            line_no = content[:m.start()].count("\n") + 1
            line_text = lines[line_no - 1].strip()[:120] if line_no <= len(lines) else ""
            secrets.append({
                "type": name,
                "severity": severity,
                "match": m.group(0)[:120],
                "line": line_no,
                "context": line_text,
            })

    # deduplicate by (type, match)
    seen = set()
    unique = []
    for s in secrets:
        key = (s["type"], s["match"])
        if key not in seen:
            seen.add(key)
            unique.append(s)

    unique.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 9))
    entropy_hits = find_high_entropy_strings(content)
    endpoints = extract_endpoints(content)
    return unique, entropy_hits, endpoints

# ─────────────────────────────────────────────
#  PRINT RESULTS
# ─────────────────────────────────────────────
def print_results(url, secrets, entropy_hits, endpoints):
    print(f"\n{'─'*70}")
    print(c(f"  📄  {url}", BOLD))
    print(f"{'─'*70}")

    # ── Secrets ──────────────────────────────────
    if secrets:
        print(c(f"\n  🔑  SECRETS / CREDENTIALS  ({len(secrets)} found)\n", BOLD))
        for s in secrets:
            sc = SEVERITY_COLOR.get(s["severity"], "")
            print(f"  {sc}[{s['severity']:<8}]{RESET}  {BOLD}{s['type']}{RESET}")
            print(f"            Line    : {s['line']}")
            print(f"            Match   : {c(s['match'], CYAN)}")
            print(f"            Context : {DIM}{s['context']}{RESET}\n")
    else:
        print(c("\n  ✅  No known secret patterns detected.\n", GREEN))

    # ── Entropy ──────────────────────────────────
    if entropy_hits:
        print(c(f"  🎲  HIGH-ENTROPY STRINGS  ({len(entropy_hits)} found)\n", BOLD))
        for h in entropy_hits[:20]:   # cap display at 20
            print(f"  {YELLOW}[ENTROPY {h['entropy']}]{RESET}  Line {h['line']}")
            print(f"            Value  : {c(h['value'], CYAN)}\n")

    # ── Endpoints ────────────────────────────────
    if endpoints:
        print(c(f"  🌐  ENDPOINTS / URLS  ({len(endpoints)} found)\n", BOLD))
        for ep in endpoints:
            print(f"  {DIM}Line {ep['line']:>5}{RESET}  {ep['url'][:100]}")
            if ep["params"]:
                for k, v in ep["params"].items():
                    print(f"              ├─ {c(k, CYAN)}: {v}")
        print()

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="js_secret_scanner.py",
        description=(
            "Scan remote JavaScript files for hardcoded secrets and credentials.\n"
            "By default only secret/credential patterns are checked.\n"
            "Use the flags below to enable additional analysis modules."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # Basic scan — secrets only (default)
  python js_secret_scanner.py urls.txt

  # Secrets + high-entropy string detection
  python js_secret_scanner.py urls.txt --entropy

  # Secrets + endpoint/URL mapping
  python js_secret_scanner.py urls.txt --endpoints

  # Full scan — everything enabled, save JSON report
  python js_secret_scanner.py urls.txt --entropy --endpoints --output report.json

  # JSON-only output (good for piping into other tools)
  python js_secret_scanner.py urls.txt --format json

  # Be polite to servers — add a 1 s delay between requests
  python js_secret_scanner.py urls.txt --delay 1.0

urls.txt format:
  One URL per line. Lines starting with # are ignored.
  Example:
    https://example.com/static/app.js
    https://cdn.example.com/bundle.min.js
    # this line is a comment
"""
    )

    parser.add_argument(
        "file",
        metavar="FILE",
        help="Path to a text file containing JS URLs, one per line"
    )
    parser.add_argument(
        "--entropy",
        action="store_true",
        default=False,
        help="Enable high-entropy string detection (catches unknown secrets by randomness)"
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=3.5,
        metavar="N",
        help="Shannon entropy threshold for --entropy (default: 3.5, higher = less noise)"
    )
    parser.add_argument(
        "--endpoints",
        action="store_true",
        default=False,
        help="Enable endpoint/URL mapping with query parameter breakdown"
    )
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Save results to this JSON file",
        default=None
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "both"],
        default="both",
        metavar="FORMAT",
        help="Output format: text | json | both  (default: both)"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        metavar="SECONDS",
        help="Delay between HTTP requests in seconds (default: 0.5)"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        metavar="SECONDS",
        help="HTTP request timeout in seconds (default: 10)"
    )
    args = parser.parse_args()

    try:
        with open(args.file, "r") as f:
            urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(c(f"[!] File not found: {args.file}", RED))
        sys.exit(1)

    if not urls:
        print(c("[!] No URLs found in the file.", YELLOW))
        sys.exit(0)

    print(c(f"\n{'='*70}", BOLD))
    print(c(f"  JS Secret Scanner  —  {len(urls)} target(s)", BOLD))
    print(c(f"{'='*70}\n", BOLD))

    all_results = []
    total_secrets = 0
    total_entropy = 0
    total_endpoints = 0

    for i, url in enumerate(urls, 1):
        print(c(f"[{i}/{len(urls)}] Fetching: {url}", DIM))
        content = fetch_js(url, timeout=args.timeout)
        if content is None:
            all_results.append({"url": url, "error": "fetch_failed"})
            continue

        secrets, entropy_hits, endpoints = scan_content(content)
        if not args.entropy:
            entropy_hits = []
        if not args.endpoints:
            endpoints = []

        total_secrets  += len(secrets)
        total_entropy  += len(entropy_hits)
        total_endpoints += len(endpoints)

        if args.format in ("text", "both"):
            print_results(url, secrets, entropy_hits, endpoints)

        all_results.append({
            "url": url,
            "secrets": secrets,
            "high_entropy_strings": entropy_hits,
            "endpoints": endpoints,
        })

        if i < len(urls):
            time.sleep(args.delay)

    # ── Summary ──────────────────────────────────
    print(f"\n{'='*70}")
    print(c("  SUMMARY", BOLD))
    print(f"{'='*70}")
    print(f"  Files scanned   : {len(urls)}")
    print(f"  Secrets found   : {c(str(total_secrets), RED if total_secrets else GREEN)}")
    print(f"  Entropy hits    : {c(str(total_entropy), YELLOW if total_entropy else GREEN)}")
    print(f"  Endpoints found : {total_endpoints}\n")

    if args.output and args.format in ("json", "both"):
        with open(args.output, "w") as f:
            json.dump(all_results, f, indent=2)
        print(c(f"  JSON results saved to: {args.output}\n", GREEN))
    elif args.format == "json" and not args.output:
        print(json.dumps(all_results, indent=2))

if __name__ == "__main__":
    main()
