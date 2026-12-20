# URL Risk Analyzer

A pure client-side static URL risk analyzer built with React + TypeScript + Vite. No backend, no external APIs, zero extra runtime dependencies.

## Disclaimer

**Static heuristic analysis only.** This tool does not query live threat databases, does not visit URLs, and cannot guarantee a link is safe or malicious. Use it as a quick signal, not a verdict.

## Features

- **Paste-and-check analysis** — enter a URL, press **Check URL** (or Enter) to analyze it locally in the browser.
- **Markdown link extraction** — inputs wrapped as `[text](url)` are unwrapped to the URL inside the parentheses before analysis.
- **Risk scoring** — produces a 0–100 score and a clear state: **SAFE**, **SUSPICIOUS**, **HIGH RISK**, or **INVALID** (invalid/unparseable input is shown as a neutral invalid state, not a safe score).
- **Transparent findings** — lists every triggered rule with severity, points, and a plain-English explanation.
- **Parsed URL breakdown** — shows protocol, hostname, port, path, query params, and flags embedded credentials when present.
- **Sample URLs** — one-click safe, suspicious, and high-risk examples for quick testing.
- **Local history** — recent checks are saved in `localStorage` (deduped, capped), with re-check and clear actions.
- **Safe display** — user-supplied URLs are rendered as plain text only (never as clickable `href`), including dangerous/high-risk inputs.
- **Interaction & accessibility polish** — subtle CSS transitions for the score/meter/results, clear focus/hover/active states, toast feedback for copy/re-check/clear actions, and `prefers-reduced-motion` support. Copy uses the Clipboard API with a native fallback.

## Heuristic rules (static)

The analyzer parses input with `new URL()` (and assumes `https://` when a scheme is missing) and applies these checks:

| Rule | Signal | Severity / points |
|---|---|---:|
| Dangerous scheme (`javascript:`, `data:`, `vbscript:`) | Executable/active content scheme | High, 100 |
| Non-HTTPS (`http:`) | Unencrypted transport | Medium, 15 |
| Unusual scheme (e.g. `ftp:`, `file:`) | Unexpected for normal web links | Medium, 10 |
| Missing scheme (assumed `https://`) | Ambiguous input | Low, 5 |
| Raw IP hostname (IPv4/IPv6) | Direct-to-IP link, often evasive | High, 40 |
| Embedded credentials (`user@host`) | `@` authority trick / credential leak | High, 45 |
| Punycode / non-ASCII hostname | Possible homograph/lookalike domain | High, 40 |
| Excessive subdomains (>= 5 labels) | Brand-burying subdomain nesting | Medium, 15 |
| Suspiciously long URL (> 120 chars; stronger > 200) | Obfuscation / hidden destination | Low/Medium, 10–15 |
| Known URL shortener (e.g. `bit.ly`, `tinyurl.com`, `t.co`) | Destination is hidden | Medium, 20 |
| Phishing keywords in host/path/query (e.g. `login`, `verify`, `secure`, `account`, `bank`, `password`) | Credential-harvesting patterns | Medium/High, 10–30 (capped) |

Scoring: points are summed and capped at 100. `>= 50` = **HIGH RISK**, `>= 20` = **SUSPICIOUS**, otherwise **SAFE**. Unparseable input returns **INVALID**.

## Tech stack

- [React](https://react.dev/) + [TypeScript](https://www.typescriptlang.org/)
- [Vite](https://vite.dev/)
- No backend, no external APIs, no extra runtime dependencies (browser `URL` API + `localStorage`).

## Getting started

```bash
npm install
npm run dev      # start the local dev server
npm run build    # typecheck (tsc -b) and production build
npm run preview  # preview the production build
```

## Project structure

```text
src/
  components/
    FindingsList.tsx    # triggered rule list
    ScoreBadge.tsx      # risk score/state badge
    UrlBreakdown.tsx    # parsed URL details
  types/
    url.ts              # shared TypeScript types
  utils/
    urlAnalyzer.ts      # static rule engine (new URL + heuristics)
  App.tsx               # app UI and history handling
  App.css               # component styles
  index.css             # base/theme styles
  main.tsx              # entry point
```

## License

This project is licensed under the [MIT License](./LICENSE).

