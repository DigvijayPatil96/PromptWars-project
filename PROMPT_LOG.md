# Prompt Log — PII Shield

This document records the development prompts, architectural decisions, refinements, and verification stages used to build **PII Shield**.

---

## 1. Initial Project Development Prompt

> Build a complete, professional, production-quality browser-based PII (Personally Identifiable Information) detection and data sanitization application called **PII Shield** (`Detect. Protect. Sanitize.`) using only HTML5, CSS3, and Vanilla JavaScript.
>
> Requirements:
> - 100% client-side processing in browser memory (no backend, no database, no external APIs, no CDNs, no `localStorage`/`sessionStorage` for sensitive data).
> - Dual input: text area with live character counter + Clear button, and local `.txt`/`.csv` upload via Browser File API.
> - Sample noisy text loader with fictional test data and repeated identifiers.
> - Modular PII detection engine (Email, Indian Phone, IPv4, PAN, Aadhaar format, Credit Cards with mandatory Luhn validation).
> - Three redaction modes: Full Mask, Partial Mask, Consistent Pseudonymization.
> - Live side-by-side highlighted diff view, statistics & privacy-safe audit summary, and Blob API sanitized file download.

---

## 2. UI & Cybersecurity Design Prompts

- **Prompt**: *Design a dark navy and blue cybersecurity-themed dashboard in pure CSS3 (`style.css`) with zero external font or icon CDNs. Include a sticky navigation bar, live `"100% Local Processing – Your data never leaves your browser."` privacy banner, accessible form controls, category color legend, responsive desktop/tablet/mobile grids, and scrollable side-by-side diff panes.*
- **Outcome**: Built `index.html` and `style.css` using system typography, inline crisp SVG icons, a restrictive `<meta http-equiv="Content-Security-Policy">` header (`connect-src 'none'`), and high-contrast semantic category badges.

---

## 3. Detection Engine & Overlap Resolution Prompts

- **Prompt**: *Implement modular detector functions (`detectEmails`, `detectPhones`, `detectIPv4`, `detectPAN`, `detectAadhaar`, `detectCreditCards`) that preserve original character offsets, support mixed-case text and common space/hyphen separators, and prevent overlapping or duplicate detections.*
- **Outcome**: Added boundary-aware regular expressions with canonical normalization (`lowercase` for emails, `uppercase` for PAN, last-10-digits for Indian phones, digits-only for cards/Aadhaar) and deterministic overlap resolution preferring longer spans and higher-specificity categories (`EMAIL` > `CARD` > `PAN` > `PHONE` > `IP` > `AADHAAR`).

---

## 4. Validation & Luhn Algorithm Prompts

- **Prompt**: *Implement `passesLuhn(digitsOnly)` for 13–19 digit credit card candidates and `detectIPv4` with strict `0–255` octet range validation so invalid numbers, software versions (`v1.2.3.4`), and failed checksums (`4532-0151-1283-0367`) are rejected.*
- **Outcome**: Implemented standard right-to-left mod-10 Luhn validation (rejecting all-zero/all-identical digit sequences and `< 13` / `> 19` lengths) and per-octet numeric bounds checking (`0 <= octet <= 255`, rejecting multi-digit leading zeros).

---

## 5. Bug-Fixing & Edge-Case Refinement Prompts

- **Fix 1 — IPv4 Trailing Punctuation Boundary**:
  - *Issue*: Unit test revealed `255.255.255.255.` (followed by a sentence period) was skipped by `(?![\d.])`.
  - *Prompt*: *Adjust IPv4 boundary lookbehind/lookahead so trailing sentence punctuation does not invalidate an otherwise valid IPv4 address while still rejecting 5-octet strings like `1.2.3.4.5`.*
  - *Resolution*: Updated lookaround to `(?<!\d\.)(?<!\d) ... (?!\.\d)(?!\d)` in `detectIPv4`.
- **Fix 2 — CSV Delimiter & Quote Preservation**:
  - *Prompt*: *Add an RFC-4180-aware CSV tokenizer (`tokenizeCsv`) so sanitized CSV cells preserve commas, semicolons, tabs, quoted fields, and escaped `""` quotes during both diff rendering and Blob export.*
  - *Resolution*: Implemented `detectCsvDelimiter`, `tokenizeCsv`, and `sanitizeCsvText` sharing one document-wide `pseudonymState`.
- **Fix 3 — Phone vs. Aadhaar Disambiguation**:
  - *Prompt*: *Ensure 12-digit `91`-prefixed Indian mobile numbers (`919876543210`) classify as `PHONE` while 4-4-4 grouped 12-digit numbers (`2345 6789 0123`) and 16-digit cards do not cross-trigger phone or Aadhaar detectors.*
  - *Resolution*: Enforced grouping/separator boundaries and span-length/priority tie-breaking in `resolveOverlaps`.

---

## 6. Testing Prompts

- **Prompt**: *Verify every requirement: Luhn validation and invalid card rejection, IPv4 `0–255` validation and invalid IP rejection, Indian phone formats, PAN, Aadhaar format, Full/Partial/Pseudonymization modes, repeated-entity consistency, CSV preservation, file upload error handling, Blob download filename generation (`_sanitized`), empty/malformed/ordinary-text invariance, and mobile responsiveness in a live browser.*
- **Outcome**: Executed automated Node unit tests for the engine and DOM/privacy/CSS integrity checks.

---

## 7. Google Cloud Run & Nginx Containerization Prompt

- **Prompt**: *Prepare the existing PII Shield HTML, CSS, and JavaScript application for deployment on Google Cloud Run using Nginx on port `8080` to serve static files (`index.html`, `style.css`, `script.js`) with zero backend, database, external API, or data transmission, leaving existing application functionality unchanged.*
- **Outcome**: Added `Dockerfile` (`nginx:1.27-alpine`, `EXPOSE 8080`), `nginx.conf` (`listen 8080`, `root /usr/share/nginx/html`, `index index.html`, gzip compression, security headers, explicit `=404` asset fallback, and `/healthz` probe endpoint), `.dockerignore`, and Cloud Run deployment documentation in `README.md`.
