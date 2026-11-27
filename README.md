# PII Shield — Client-Side Data Sanitization Tool

**Detect. Protect. Sanitize.**

PII Shield is a 100% browser-local, zero-dependency web application for detecting, classifying, highlighting, and redacting Personally Identifiable Information (PII) in pasted text or `.txt` / `.csv` files.

> **Privacy Guarantee:** `100% Local Processing – Your data never leaves your browser.`
> No backend server, no database, no external APIs, no CDN scripts, no analytics, and no `localStorage`/`sessionStorage` persistence of raw sensitive text.

---

## Features

- **Dual Local Input Methods**:
  - **Paste Text**: Interactive editor with live character and line counts plus one-click **Clear**.
  - **Local File Upload**: Drag-and-drop or browse `.txt` and `.csv` files using the browser **File API** (`FileReader`), displaying filename and size while enforcing a 5 MB memory safety limit and rejecting unsupported/binary files.
- **Sample Noisy Text Loader**: One-click **"Load Sample Data"** button populated strictly with fictional test data (including repeated emails/phones/PANs/Aadhaar-format values, Luhn-valid test cards, invalid card/IP decoys, and normal non-sensitive prose).
- **Modular PII Detection Engine**:
  - **Email Addresses**: Standard format detection with case-insensitive canonical normalization.
  - **Indian Mobile Phone Numbers**: Supports 10-digit (`[6-9]XXXXXXXXX`), `+91`, and `91-` prefixed formats with space/hyphen separators while rejecting random digits or embedded IDs.
  - **IPv4 Addresses**: Dotted-quad detection with strict `0–255` per-octet validation and rejection of invalid octets or software version strings (`v1.2.3.4`).
  - **Indian PAN**: Validates `ABCDE1234F` (5 letters, 4 digits, 1 letter) across mixed case.
  - **Aadhaar-Format Numbers**: Detects 12-digit sequences (`XXXX XXXX XXXX`, `XXXX-XXXX-XXXX`, `XXXXXXXXXXXX`). *Note: Format detection does not confirm genuine issuance or official validity.*
  - **Credit Card Numbers (Mandatory Luhn Checksum)**: Detects 13–19 digit candidates with spaces/hyphens and classifies them **only** if they pass Luhn (mod-10) validation.
- **Three Selectable Redaction Modes**:
  1. **Full Mask**: Replaces every detected entity with `[REDACTED]`.
  2. **Partial Mask**: Preserves minimal verification context (`di******@example.com`, `XXXXXX1234`, `XXXX-XXXX-XXXX-1234`, `ABXXX1234X`, `XXXX XXXX 1234`, `192.XXX.XXX.XXX`).
  3. **Consistent Pseudonymization**: Assigns deterministic per-document placeholders (`EMAIL_01`, `PHONE_01`, `PAN_01`, `AADHAAR_01`, `CARD_01`, `IP_01`) so repeated entities map consistently and reset on new/cleared documents.
- **Live Side-by-Side Diff View**: Scrollable Original vs. Sanitized panels with category-color highlights, legend, and preserved line breaks.
- **Statistics & Privacy-Safe Audit Summary**: Occurrence counts vs. unique identifier counts per category, distribution bars, and a sensitive-value-free audit log.
- **CSV-Preserving Sanitized Export**: Downloads sanitized `.txt` or `.csv` via the browser **Blob API** (`<name>_sanitized.<ext>`), preserving CSV delimiters, quotes, and escaped fields.

---

## Project Structure

```text
PromptWars-project/
├── index.html      # Semantic HTML5 cybersecurity dashboard & CSP policy
├── style.css       # Dark navy/blue responsive CSS3 styling (zero external fonts/CDNs)
├── script.js       # Modular PII detection, Luhn validation, CSV parser, redaction & UI controller
├── Dockerfile      # Nginx container definition for Google Cloud Run (port 8080)
├── nginx.conf      # Nginx static server configuration on port 8080
├── .dockerignore   # Excludes git metadata and docs from container build context
├── README.md       # Project documentation & usage instructions
└── PROMPT_LOG.md   # Record of development prompts and iterations
```

---

## How to Run

Because PII Shield uses only **HTML5, CSS3, and Vanilla JavaScript** with zero build steps or dependencies:

1. **Direct Browser Open**: Double-click `index.html` (or open it via `File -> Open File` in Chrome, Edge, Firefox, or Safari).
2. **Optional Static Preview**: Serve locally using any static server (e.g., VS Code Live Server) and visit `http://localhost:<port>`.

---

## How Detection, Luhn Validation & Privacy Work

- **Overlap Resolution**: All enabled detectors emit `{ category, start, end, text, canonical }` spans. Overlapping matches are resolved deterministically by favoring longer spans first and higher validation specificity second (`EMAIL` > `CARD` > `PAN` > `PHONE` > `IP` > `AADHAAR`).
- **Luhn Validation**: Candidate 13–19 digit sequences are stripped of spaces/hyphens, checked against uniform-digit rejection, and summed from right to left while doubling every second digit (subtracting 9 when >= 10). Only sums divisible by `10` pass.
- **Strict Client-Side Privacy**:
  - Enforced Content Security Policy (`connect-src 'none'; form-action 'none';`).
  - Zero `fetch` / `XMLHttpRequest` calls and zero `localStorage` / `sessionStorage` usage.
  - All state resides in volatile JavaScript memory and is wiped on **Clear**.
  - Regex/heuristic detection improves sanitization coverage but cannot guarantee 100% detection of every possible PII format.

---

## Deploying to Google Cloud Run (Nginx Static Container)

PII Shield includes `Dockerfile`, `nginx.conf`, and `.dockerignore` to serve the static frontend (`index.html`, `style.css`, `script.js`) on port `8080` while keeping **100% of PII detection and redaction inside the user's browser**.

### Local Docker Test

```bash
docker build -t pii-shield .
docker run --rm -p 8080:8080 pii-shield
```

Open `http://localhost:8080` in your browser and confirm `index.html`, `style.css`, and `script.js` load with HTTP `200` and `/healthz` returns `ok`.

### Deploy Directly from Source to Cloud Run

1. Authenticate and select your Google Cloud project:
   ```bash
   gcloud auth login
   gcloud config set project YOUR_PROJECT_ID
   ```
2. Enable Cloud Run and Cloud Build APIs (one-time setup):
   ```bash
   gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com
   ```
3. Build and deploy from the repository root:
   ```bash
   gcloud run deploy pii-shield \
     --source . \
     --region asia-south1 \
     --platform managed \
     --allow-unauthenticated \
     --port 8080
   ```

Cloud Run builds the `Dockerfile` via Cloud Build, serves the static assets through Nginx on port `8080`, and exposes the HTTPS URL while enforcing `connect-src 'none'` in the browser so user data is never transmitted back to any server.
