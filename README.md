<div align="center">

# 🛡️ CyberShield URL Analytics

**AI-powered URL security & vulnerability analysis platform**

Scan any public URL and get real DNS, TLS, header, clickjacking and technology analysis, scored 0–100, explained by Gemini AI and exportable as a professional PDF report.

![Node](https://img.shields.io/badge/Node.js-18%2B-00ff41?logo=node.js&logoColor=white&labelColor=000)
![React](https://img.shields.io/badge/React-18-00ff41?logo=react&logoColor=white&labelColor=000)
![MongoDB](https://img.shields.io/badge/MongoDB-optional-00ff41?logo=mongodb&logoColor=white&labelColor=000)
![Gemini](https://img.shields.io/badge/AI-Gemini-00ff41?logo=googlegemini&logoColor=white&labelColor=000)
![License](https://img.shields.io/badge/License-MIT-00ff41?labelColor=000)

</div>

---

## Table of contents

- [Features](#features)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [API reference](#api-reference)
- [Scoring model](#scoring-model)
- [Security & privacy](#security--privacy)
- [Known limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Author](#author)

---

## Features

- **Live scanning, no mock data** — every value is measured from the target at scan time. Invalid, unresolvable or unreachable URLs return a clear error message.
- **DNS & IP analysis** — real IPv4/IPv6 addresses (the same source as `nslookup`), TTL, reverse DNS, name servers, MX, SPF, DMARC and CAA.
- **TLS/SSL analysis** — live handshake, certificate issuer, validity, key type and size, hostname match, chain, negotiated cipher, and which of TLS 1.0 / 1.1 / 1.2 / 1.3 the server accepts.
- **Security header grading** — 10 headers marked **pass / weak / missing** with the exact fix to add, plus a header score and letter grade.
- **Accurate clickjacking detection** — follows browser rules (CSP `frame-ancestors` overrides `X-Frame-Options`) and runs a **live iframe test** only when the headers allow embedding.
- **Technology fingerprinting** — web servers, CDN/WAF, frameworks, CMS, analytics and more, with logos and versions where exposed.
- **Vulnerability findings** — each finding has a severity, priority (P1–P5), evidence and a fix.
- **Seven 0–100 scores** — overall, encryption, headers, clickjacking, technology hygiene, protection, DNS & email.
- **Gemini AI analyst** — executive summary, risk explanation, per-finding remediation, action plan and awareness tips, generated only from the measured data.
- **Professional PDF report** — dark themed, aligned tables, page numbers, fast export.
- **Dashboard & history** — risk distribution, top technologies, score timeline, searchable and filterable scan history.
- **Hacker-style UI** — black and green theme.

## Screenshots

> Add your own screenshots to `docs/screenshots/` using these file names.

| Scanner | Overview |
|---|---|
| (![Scanner](image.png)) | (![Overview](image-1.png)) |

| Headers analysis | Clickjacking test |
|---|---|
| (![Headers](image-2.png)) | (![Clickjacking](image-3.png)) |

| AI report | PDF report |
|---|---|
| (![AI report](image-4.png)) | (![PDF](image-5.png)) |

| Dashboard | History |
|---|---|
| (![Dashboard](image-7.png)) | (![History](image-6.png)) |

## How it works

```
User enters URL
      ↓
URL validation + SSRF guard (blocks private / internal addresses)
      ↓
DNS lookup  ║  TLS handshake  ║  HTTP fetch + redirects   (run in parallel)
      ↓
Header analysis · Clickjacking · Technology fingerprint · Hygiene checks
      ↓
Scoring engine + vulnerability findings (severity, priority, fix)
      ↓
Gemini AI analyst (only sees the measured data)
      ↓
Report page  →  PDF export
```

1. The server validates the URL, resolves the host and refuses private, loopback or internal addresses.
2. DNS, TLS and HTTP scans run in parallel to keep scans fast.
3. The results pass through the analyzers and the scoring engine, which produce scores and findings.
4. The frontend shows the report immediately; Gemini's analysis loads afterwards and fills the AI sections.
5. The PDF is rendered from the same data with headless Chrome.

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React 18, Vite, CSS (custom black/green theme), SVG charts |
| Backend | Node.js, Express |
| Scanning | Node `dns`, `tls`, `crypto` (X.509), `undici`, Cheerio |
| AI | Google Gemini (Flash / Flash-Lite) via REST, JSON output |
| Reports | Puppeteer (headless Chrome) |
| Database | MongoDB + Mongoose (optional); in-memory store by default |
| Security | Helmet, express-rate-limit, CORS, input validation, SSRF protection |

## Project structure

```
CyberShield-URL-Analytics/
├── client/
│   ├── public/fonts/            # optional custom font (e.g. Hackernoon)
│   ├── src/
│   │   ├── App.jsx              # pages, report tabs, dashboard, history
│   │   ├── api.js               # API client
│   │   ├── main.jsx
│   │   └── styles.css           # black/green theme
│   ├── index.html
│   ├── package.json
│   └── vite.config.js           # dev proxy to the API
├── server/
│   ├── src/
│   │   ├── ai/geminiAnalyzer.js
│   │   ├── reports/pdfGenerator.js
│   │   ├── scanners/
│   │   │   ├── index.js         # scan orchestrator
│   │   │   ├── dnsScanner.js
│   │   │   ├── tlsScanner.js
│   │   │   ├── httpScanner.js
│   │   │   ├── headerScanner.js
│   │   │   ├── clickjackScanner.js
│   │   │   ├── techScanner.js
│   │   │   └── scoring.js       # hygiene, findings, scores
│   │   ├── utils/target.js      # URL validation + SSRF guard
│   │   ├── routes.js
│   │   ├── store.js             # in-memory or MongoDB history
│   │   └── index.js
│   ├── .env.example
│   └── package.json
├── docs/screenshots/
├── .gitignore
├── LICENSE
└── README.md
```

## Installation

### Prerequisites

- Node.js **18.18+** and npm
- A **Google Gemini API key** ([Google AI Studio](https://aistudio.google.com/))
- Chrome or Edge (used for PDF export)
- MongoDB (optional, for persistent history)

### Setup

```bash
# 1. Clone
git clone https://github.com/SANTHOSH-1909/CyberShield-URL-Analytics.git
cd CyberShield-URL-Analytics

# 2. Backend
cd server
cp .env.example .env        # Windows: copy .env.example .env
npm install
npm run dev                 # http://localhost:5000

# 3. Frontend (new terminal)
cd client
npm install
npm run dev                 # http://localhost:5173
```

### Environment variables (`server/.env`)

| Variable | Required | Description |
|---|---|---|
| `PORT` | No | API port (default `5000`) |
| `CLIENT_ORIGIN` | No | Allowed frontend origin(s), comma separated (default `http://localhost:5173`) |
| `GEMINI_API_KEY` | For AI report | Google AI Studio key |
| `GEMINI_MODELS` | No | Model ids tried in order. Confirm exact Flash / Flash-Lite ids in AI Studio |
| `MONGO_URI` | No | Enables persistent scan history. Without it, history lives in memory |
| `CHROME_PATH` | No | Path to `chrome.exe` / `msedge.exe` if PDF export cannot find a browser |

If PDF export reports that no Chrome was found, run `npx puppeteer browsers install chrome` inside `server/`, or set `CHROME_PATH`.

## Usage

1. Open `http://localhost:5173` and enter a URL such as `example.com`.
2. Review the **Overview** for the overall score, risk level and score breakdown.
3. Use the tabs: **Findings**, **Headers**, **TLS/SSL**, **DNS & IP**, **Technologies**, **Clickjacking**, **AI Report**.
4. Click **Download PDF** to export the report.
5. Open **Dashboard** for charts and **History** to search and reopen past scans.

## API reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Run a scan. Body: `{ "url": "example.com" }` |
| `GET` | `/api/scan/:id` | Fetch a stored scan |
| `POST` | `/api/scan/:id/ai` | Generate (or fetch) the Gemini analysis |
| `GET` | `/api/scan/:id/pdf` | Download the PDF report |
| `GET` | `/api/scans` | Scan history summaries |
| `GET` | `/api/stats` | Dashboard statistics |

## Scoring model

| Score | Weight in overall |
|---|---|
| Encryption (TLS) | 25% |
| Security headers | 25% |
| Technology hygiene (cookies, mixed content, version disclosure) | 20% |
| Clickjacking defence | 10% |
| DNS & email authentication | 10% |
| Protection layers (CDN/WAF, HSTS, CSP) | 10% |

Risk levels: **85+ Low · 65–84 Medium · 40–64 High · below 40 Critical**.
Finding priorities: Critical = P1, High = P2, Medium = P3, Low = P4, Info = P5.

## Security & privacy

- **Passive analysis only** — the scanner behaves like a browser visiting the page and reading public DNS and TLS data. It does not attack, fuzz or exploit anything.
- **SSRF protection** — private, loopback and internal addresses are blocked, including after redirects.
- **Platform hardening** — Helmet, rate limiting, request size limits and input validation.
- **Secrets stay on the server** — the Gemini key is never sent to the browser. `.env` is git-ignored.
- **What Gemini receives** — a compact JSON summary of the scan (scores, headers, TLS facts, technologies, findings), not page content.
- **Stored data** — scan results are kept in memory or in your own MongoDB. Nothing is sent to third parties apart from Gemini.
- **Responsible use** — only scan sites you own or have permission to assess.

## Known limitations

- Databases and private back-end runtimes cannot be detected from outside, so they are not reported.
- It does not test for application-level bugs such as SQL injection or XSS in forms.
- DNS answers can differ by region, resolver and CDN.
- TLS 1.0 / 1.1 probing depends on the local OpenSSL build and may show as untested.
- Sites behind aggressive bot protection may block or alter the scanner's requests.
- Without `MONGO_URI`, history is lost when the server restarts.
- Technology logos load from a public icon CDN and need internet access.
- Gemini model ids may change over time; adjust `GEMINI_MODELS` if needed.
- JWT authentication is not included yet.

## Roadmap

- [ ] User authentication (JWT) and per-user history
- [ ] Scheduled re-scans with email alerts
- [ ] Known-CVE matching for detected software versions
- [ ] Subdomain discovery and security.txt / robots.txt checks
- [ ] Browser extension to check a link before opening it
- [ ] Docker setup and CI pipeline
- [ ] Compare two scans side by side

## Contributing

Contributions are welcome.

1. Fork the repository
2. Create a branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "Add your feature"`
4. Push the branch: `git push origin feature/your-feature`
5. Open a pull request describing what changed and why

Please keep scanners passive, never commit secrets, and add clear error messages for failures.

## License

Released under the [MIT License](LICENSE).

## Author

<div align="center">

**SANTHOSH M**

[![GitHub](https://img.shields.io/badge/GitHub-SANTHOSH--1909-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/SANTHOSH-1909)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-santhosh--m-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/santhosh-m-8b4699325/)
[![Instagram](https://img.shields.io/badge/Instagram-_san___sh-E4405F?style=for-the-badge&logo=instagram&logoColor=white)](https://www.instagram.com/_san___sh)
[![Email](https://img.shields.io/badge/Email-maharajansanthosh1979%40gmail.com-D14836?style=for-the-badge&logo=gmail&logoColor=white)](mailto:maharajansanthosh1979@gmail.com)

</div>