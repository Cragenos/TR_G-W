# Log translator

![CI](https://github.com/Cragenos/TR_G-W/actions/workflows/ci.yml/badge.svg)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18640/badge)](https://www.bestpractices.dev/en/projects/18640)

A local web app that turns raw Graylog, Wazuh and generic logs into plain-language
explanations - what happened, how serious it is and where - in Polish or English.
For people who do not want (or need) to read technical jargon.
Full documentation (Polish): [README.md](README.md).

![Main view](docs/screenshots/app-overview-pl.png)

## Run

Nothing to install: open `index.html` in a browser (works on Windows, macOS and
Linux). The app runs entirely on your machine.

- Windows: double-click or `start index.html`
- macOS: double-click or `open index.html`
- Linux: double-click or `xdg-open index.html`

Requirements: a modern browser (Chrome/Edge 80+, Firefox 113+, Safari 16.4+) -
it uses `DecompressionStream` (`.gz`/`.zip`), `ReadableStream` and `BigInt64`.
Plain text logs work more widely.

Optional AI: any OpenAI-compatible server (e.g. local [Ollama](https://ollama.com))
or Google Gemini - configure it in the "AI settings" panel. The API key lives
only in the browser tab's memory.

## What it does

- **Formats** (all processed locally):
  - security platforms: Wazuh JSON, Graylog GELF and server log, Suricata EVE
    JSON, Kubernetes audit, AWS CloudTrail;
  - firewalls, routers, switches: Stormshield/Fortinet/iptables-ufw key=value,
    Netgear-like routers, Cisco ASA and switches, HAProxy, Apache/nginx access
    logs;
  - systems and servers: syslog/RFC3164, Windows Event Log XML, CRI
    (Kubernetes), nginx and Apache error logs, PostgreSQL, MySQL/MariaDB,
    generic JSON (Docker, journald, winlogbeat) and plain text.
- **Search**: words, "phrases", -exclusions, field:value, /regex/, match
  highlighting.
- **Filters**: severity/host/source chips, time range (also by clicking a chart
  bar), sorting, grouping toggle, click a fact to pivot.
- **Statistics**: events over time, busiest hosts, incidents (brute force,
  success after failures).
- **Sensitive data masking**: passwords, tokens, e-mails, IPs, cards (Luhn),
  PESEL, IBAN (checksums), custom patterns - numbered placeholders.
- **Reports**: Markdown, CSV, JSON, HTML, filtered raw lines, print/PDF -
  with an incidents section; compare with a second file.
- **Import**: files (`.log`, `.txt`, `.json`, `.jsonl`, `.gz`, `.zip`) and the
  Graylog / Wazuh indexer API.
- **AI (optional)**: per-event explanations and a whole-file summary, streaming,
  retries, cancel, incidents included in the summary prompt.
- **Custom explanation rules** with import/export.

## Privacy and security

Log content is rendered as text only (no HTML injection), the page has a strict
CSP, `http://` to remote hosts is blocked by default, decompression and regex
input are bounded, and all user regexes run on a linear-time Rust engine
compiled to WASM. Nothing is stored except the theme, custom rules and masking
settings. See [SECURITY.md](SECURITY.md) for the CVSS assessment.

Masking is best effort - review a report before sharing it.

## Tests

Node.js only, no dependencies:

```
node tests/run.js
```

Optional property-based fuzzing with fast-check and type checking with TypeScript
are dev tools declared in `package.json` and pinned in `package-lock.json`
(installed in CI with `npm ci`):

```
npm ci
node tests/run.js
npm run typecheck
```

Without `npm ci`, `node tests/run.js` still works and skips the fast-check
properties. `npm ci` requires Node.js 22.12+ (for fast-check).

## License

MIT - see [LICENSE](LICENSE).
