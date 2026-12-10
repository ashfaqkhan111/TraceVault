# TraceVault
 
**Digital evidence. Clearer insights.**
 
TraceVault is an AI-assisted digital forensics web application. Upload a suspicious email or file and TraceVault fingerprints it, runs email, file and malware checks, explains the findings in plain language, and produces a downloadable forensic report with a chain of custody.
 
Built by a team of four Informatics students for **Arbiter Hacks V1**.
 
🔗 **Live demo:** [tracevault-bice.vercel.app](https://tracevault-bice.vercel.app/)
 
> TraceVault is an **investigation aid**, not a replacement for a qualified forensic examiner. Automated indicators and AI-generated explanations require human review and are not definitive proof that a file is safe, malicious, authentic or fraudulent.
 
## Table of Contents
 
- [Features](#features)
- [How It Works](#how-it-works)
- [Supported Evidence](#supported-evidence)
- [Forensic Checks](#forensic-checks)
- [Try It: Test Files](#try-it-test-files)
- [Technology Stack](#technology-stack)
- [Architecture](#architecture)
- [Repository Structure](#repository-structure)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [API Reference](#api-reference)
- [Testing](#testing)
- [Security and Responsible Use](#security-and-responsible-use)
- [Known Limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Team](#team)
- [License](#license)
 
## Features
 
- [x] User registration, login, password reset, profile and account settings
- [x] Evidence upload with file-type and size validation
- [x] SHA-256 file hashing and magic-byte signature verification
- [x] Metadata extraction (PDF, images, archives including Office/OpenDocument containers, executables)
- [x] Email forensics: SPF / DKIM / DMARC, header mismatches, link and attachment inspection
- [x] Malware triage: EICAR signature, macros, zip-slip, zip bombs, double extensions, disguised executables, entropy
- [x] Risk scoring (0–100) per module and overall, with severity-ranked findings
- [x] AI summaries with **Google Gemini**, grounded only in recorded findings (rule-based fallback when no API key is set)
- [x] Chain of custody and investigation timeline for every piece of evidence
- [x] Downloadable PDF forensic reports
- [x] Dashboard, analysis history, notifications and re-analysis
- [x] Responsive interface
- [x] Deployed on Vercel + Supabase PostgreSQL; automated tests for the Spring Boot forensic pipeline
 
## How It Works
 
1. **Upload:** The investigator submits an evidence file from the *New Verification* page.
2. **Analyze:** The backend hashes the file, verifies its signature and runs the relevant modules: file forensics, metadata integrity, malware triage and, for `.eml` files, email forensics.
3. **Score:** Each module produces a 0–100 risk score. These combine into an overall score and label: `LOW`, `MEDIUM`, `MEDIUM_HIGH` or `HIGH`.
4. **Explain:** Gemini turns the recorded findings into a short plain-language summary with key risks and a recommended next step.
5. **Report:** The investigator reviews findings, metadata, timeline, chain of custody and limitations, then downloads a PDF report. Every analysis is saved to history.
 
## Supported Evidence
 
| Format | Extension |
|---|---|
| PDF documents | `.pdf` |
| Images | `.jpg`, `.png` |
| Emails | `.eml` |
| Office / OpenDocument | `.docx`, `.odt` |
| Archives | `.zip` |
| Android packages | `.apk` |
| Windows executables | `.exe` |
| Memory dumps | `.dmp` |
 
**Size limit:** 4 MB on the Vercel deployment (serverless payload limit) and 100 MB on the Spring Boot backend. Other file types are rejected with a clear error message.
 
## Forensic Checks
 
**File forensics & metadata integrity**
- SHA-256 hash; magic-byte signature compared with the declared extension
- PDF producer/creator tools and creation vs. modification dates
- Image dimensions and editing software (e.g. Photoshop, GIMP, Canva, AI image generators)
- Archive contents listing
 
**Email forensics** (`.eml`)
- SPF, DKIM and DMARC results
- `From` vs. `Reply-To` / `Return-Path` domain mismatches
- Link inspection: display-text vs. real-destination mismatch, raw IP hosts, Punycode homographs, high-abuse TLDs, URL shorteners, credential-lure paths over HTTP
- Dangerous attachments and urgency / credential-lure language
 
**Malware triage**
- EICAR antivirus test signature
- Executables or scripts packed inside archives
- Embedded VBA macros (`vbaProject.bin`)
- Zip-slip path traversal (`../`) and zip-bomb compression ratios
- Deceptive double extensions (e.g. `invoice.pdf.exe`)
- Executables disguised as other file types
- High Shannon entropy (possible packing or obfuscation)
 
## Try It: Test Files
 
The `testFiles/` folder contains safe samples for demonstrating the platform:
 
| File | What it demonstrates |
|---|---|
| `eicar_com.zip` | Malware triage: EICAR test signature and an executable inside an archive (**HIGH** risk) |
| `eicar_com2.zip` | The same EICAR file nested inside a second ZIP |
| `t.txt` | Input validation: unsupported file types are rejected |
 
> EICAR is the industry-standard, **harmless** antivirus test file. Some antivirus software may still quarantine it when you download the repository.
 
For an email demo, upload any synthetic `.eml` with failed SPF/DKIM/DMARC and a mismatched link. Never upload real personal emails or private evidence.
 
## Technology Stack
 
| Component | Technology |
|---|---|
| Frontend | HTML, CSS, vanilla JavaScript |
| Production API | Node.js 20 serverless functions on Vercel (`api/`) |
| Alternative backend | Java 21, Spring Boot 4, Spring Security, Spring Data JPA, Maven |
| Database | PostgreSQL (Supabase in production) |
| AI | Google Gemini (`gemini-2.5-flash` by default) |
| Upload parsing | Busboy (Node), Spring multipart (Java) |
| Hosting | Vercel (frontend + API); optional Render blueprint for the Spring Boot backend |
| Version control | Git and GitHub |
 
## Architecture
 
```text
Browser (HTML/CSS/JS)
        │  fetch /api/...  (session cookie + CSRF token)
        ▼
API layer ── Vercel serverless (api/index.js)  ── or ──  Spring Boot (backend/)
        │
        ├── Forensic engine: hashing, signature, metadata, email, malware triage, risk scoring
        ├── AI summary: Google Gemini (rule-based fallback)
        ├── PDF report generator
        ▼
PostgreSQL (Supabase): users, cases, evidence, analyses, findings, module scores,
                       email messages & links, timeline, chain of custody, reports, notifications
```
 
- The two backends run the same forensic pipeline and expose the same REST API, so the frontend works with either.
- `frontend/js/api.js` is the only file that talks to the backend. It uses same-origin `/api` on Vercel and `http://localhost:8080/api` locally.
- Security, validation and ownership checks are enforced on the server. The frontend is not a security boundary.
 
## Repository Structure
 
```text
TraceVault/
├── index.html                  # Landing page
├── frontend/
│   ├── pages/                  # Public, auth and app pages
│   ├── css/                    # Design tokens (variables.css) and page styles
│   ├── js/                     # Page scripts; api.js = backend client, config.js = API URL
│   └── assets/                 # Logos and icons
├── api/                        # Vercel serverless API (Node.js)
│   ├── index.js                # REST router: auth, analyses, dashboard, reports, notifications
│   └── _lib/
│       ├── forensics.js        # Forensic engine, Gemini summary, PDF report
│       ├── auth.js             # Sessions, password hashing, CSRF
│       └── db.js               # PostgreSQL connection
├── backend/                    # Spring Boot backend (Java)
│   ├── src/main/java/com/tracevault/backend/
│   │   ├── controller/  service/  service/forensic/
│   │   ├── entity/  repository/  dto/  enms/  config/
│   ├── src/test/               # Forensic pipeline tests
│   ├── Dockerfile
│   └── pom.xml
├── testFiles/                  # Safe demo samples (EICAR, unsupported type)
├── vercel.json                 # Vercel routing, headers and function config
├── render.yaml                 # Optional Render deployment for Spring Boot + PostgreSQL
├── package.json
└── .env.example
```
 
## Getting Started
 
### Prerequisites
 
- Git
- Node.js 20+ (Vercel API) **or** JDK 21 (Spring Boot backend)
- A PostgreSQL database (local, or a free Supabase project)
- Optional: a Google Gemini API key
 
### 1. Clone the repository
 
```bash
git clone https://github.com/ashfaqkhan111/TraceVault.git
cd TraceVault
cp .env.example .env    # then fill in your values
```
 
### 2. Create the database tables
 
The tables are generated from the JPA entities. Point the Spring Boot backend at your database and start it once (`spring.jpa.hibernate.ddl-auto=update` creates them), as in Option B below. Both backends then use the same schema.
 
### 3a. Option A: Run with the Vercel API (same setup as the live demo)
 
```bash
npm install
npm i -g vercel
vercel dev
# open http://localhost:3000
```
 
Set `DATABASE_URL`, `AUTH_SECRET` and optionally `GEMINI_API_KEY` in `.env`, or in the Vercel project settings when you deploy.
 
### 3b. Option B: Run with the Spring Boot backend
 
```bash
cd backend
./mvnw spring-boot:run          # Windows: mvnw.cmd spring-boot:run
# API on http://localhost:8080/api
```
 
Then serve the frontend from the project root in a second terminal:
 
```bash
python3 -m http.server 8000
# open http://localhost:8000/index.html
```
 
When the frontend runs on `localhost`, it automatically calls `http://localhost:8080/api`. To use a different backend URL, set `window.TRACEVAULT_API_URL` in `frontend/js/config.js`.
 
### Deploying
 
- **Vercel:** import the repository, add the environment variables and deploy. `vercel.json` already configures routing and security headers.
- **Render (optional):** `render.yaml` deploys the Spring Boot backend and a PostgreSQL database with Docker.
 
## Configuration
 
All settings come from environment variables. See `.env.example`.
 
| Variable | Used by | Purpose |
|---|---|---|
| `DATABASE_URL` | Vercel API | PostgreSQL connection string (e.g. Supabase) |
| `AUTH_SECRET` | Vercel API | Long random secret for session signing |
| `GEMINI_API_KEY` | Both | Enables live Gemini summaries (optional) |
| `GEMINI_MODEL` | Both | Gemini model, default `gemini-2.5-flash` |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USERNAME`, `DB_PASSWORD`, `DB_SSLMODE` | Spring Boot | PostgreSQL connection |
| `SERVER_PORT` | Spring Boot | API port, default `8080` |
| `TRACEVAULT_FRONTEND_URL` | Spring Boot | Frontend URL used in links (e.g. password reset) |
| `TRACEVAULT_CORS_ALLOWED_ORIGINS` | Spring Boot | Allowed frontend origins |
| `COOKIE_SAME_SITE`, `COOKIE_SECURE` | Spring Boot | Session cookie policy (`None` / `true` for cross-site HTTPS) |
 
Never commit `.env`, API keys, real credentials or real evidence files.
 
## API Reference
 
Main endpoints (all under `/api`). Endpoints that return private data require an authenticated session and check that the user owns the data.
 
| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/auth/csrf` | Get a CSRF token |
| `POST` | `/auth/register` · `/auth/login` · `/auth/logout` | Account access |
| `GET` | `/auth/me` | Current user |
| `POST` | `/auth/forgot-password` · `/auth/reset-password` | Password recovery |
| `PUT` / `DELETE` | `/account` · `/account/password` · `/account/settings` | Manage the account |
| `GET` | `/dashboard` | Dashboard statistics, timeline and AI overview |
| `POST` | `/analyses` | Upload evidence (multipart) and run the analysis |
| `GET` | `/analyses` | The user's analysis history |
| `GET` | `/analyses/{id}` · `/analyses/{id}/detail` | Analysis summary / full report data |
| `GET` | `/analyses/{id}/report/pdf` | Download the PDF report |
| `POST` | `/analyses/{id}/reanalyze` | Re-run an analysis |
| `GET` / `PUT` | `/notifications/me` · `/notifications/{id}/read` · `/notifications/me/read-all` | Notifications |
| `POST` | `/contact-messages` | Contact form |
 
## Testing
 
The Spring Boot backend includes automated tests for the forensic pipeline (`ForensicPipelineTests`):
 
- PDF metadata tampering and embedded JavaScript detection
- Email spoofing, authentication failures and phishing links
- EICAR and archive hazard detection
- Gemini fallback summary and PDF report generation
 
```bash
cd backend
./mvnw test
```
 
For manual testing, use the samples in `testFiles/` (see [Try It: Test Files](#try-it-test-files)).
 
## Security and Responsible Use
 
TraceVault is intended for lawful analysis of files that users own or are authorized to examine.
 
- **Uploads are untrusted input.** Format, size and content are validated on the server, not only by filename.
- **Uploaded files are never executed.** Analysis is static: bytes, headers and structure only.
- **Accounts are protected.** Passwords are hashed (scrypt on Vercel, BCrypt on Spring Boot). Sessions use HttpOnly cookies, state-changing requests require a CSRF token, and every analysis is scoped to its owner.
- **Security headers:** `X-Content-Type-Options`, `X-Frame-Options: DENY` and a strict referrer policy.
- **AI explanations stay grounded.** Gemini only receives recorded findings and is instructed to separate observed evidence from heuristic indicators and to avoid absolute verdicts.
- **A hash identifies bytes.** On its own it does not prove integrity unless compared with a trusted reference hash.
- **Test responsibly.** Use synthetic or authorized samples. Don't send private evidence to third-party AI services without authorization.
 
## Known Limitations
 
- Analysis is static and heuristic. TraceVault does not run files in a sandbox or query antivirus or threat-intelligence databases.
- Malware triage detects known indicators and the EICAR test signature, not every real-world malware family.
- On Vercel, uploads are limited to 4 MB and the original file is analyzed in memory. Its hash and findings are stored, but the file itself is not kept.
- Without `GEMINI_API_KEY`, summaries come from a rule-based fallback.
- Timestamps are shown in Japan Standard Time (UTC+9) by default.
 
## Roadmap
 
- [ ] Sandbox (dynamic) analysis and hash reputation lookups (e.g. VirusTotal)
- [ ] More formats: `.msg` emails, `.xlsx` / `.pptx`, video and audio
- [ ] Persistent evidence storage (e.g. Supabase Storage) for re-download
- [ ] Shared cases and team collaboration
- [ ] Flyway migrations and a committed SQL schema
- [ ] Configurable time zone per user
 
## Team
 
Developed by a four-person Informatics student team for **Arbiter Hacks V1**.
 
## License
 
No license has been specified yet. Until a `LICENSE` file is added, do not assume the project may be reused, redistributed or modified.
 
