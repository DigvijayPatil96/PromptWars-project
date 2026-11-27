/* ==========================================================================
   PII Shield — Client-Side Detection, Redaction & Sanitization Engine
   Pure Vanilla JavaScript · 100% Browser-Local Processing
   ========================================================================== */

(function (globalScope) {
  "use strict";

  const CATEGORY_ORDER = ["EMAIL", "PHONE", "IP", "PAN", "AADHAAR", "CARD"];

  const CATEGORY_META = {
    EMAIL: { label: "Email", prefix: "EMAIL", priority: 6, colorVar: "var(--cat-email)" },
    CARD: { label: "Credit Card", prefix: "CARD", priority: 5, colorVar: "var(--cat-card)" },
    PAN: { label: "PAN", prefix: "PAN", priority: 4, colorVar: "var(--cat-pan)" },
    PHONE: { label: "Phone", prefix: "PHONE", priority: 3, colorVar: "var(--cat-phone)" },
    IP: { label: "IPv4", prefix: "IP", priority: 2, colorVar: "var(--cat-ip)" },
    AADHAAR: { label: "Aadhaar", prefix: "AADHAAR", priority: 1, colorVar: "var(--cat-aadhaar)" }
  };

  const MODE_LABELS = {
    full: "Full Mask",
    partial: "Partial Mask",
    pseudonym: "Consistent Pseudonymization"
  };

  const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB local memory safety limit

  const SAMPLE_DATA = [
    "=== PII Shield Fictional Support & Audit Sample (Test Data Only) ===",
    "Ticket ID: TKT-2026-4410 | Date: 2026-11-27 | Build: v2.14.3 | Amount: INR 14,500.00",
    "",
    "1. Primary Contact & Escalation:",
    "Customer Digvijay Patil can be reached at digvijay.patil@example.com or +91 98765 43210.",
    "Backup contact: priya.sharma@fintech-demo.in, Mobile: 91-9123456789 and 8877665544.",
    "Follow-up sent again to Digvijay.Patil@example.com and +91 98765 43210 (repeated entities).",
    "Secondary note: call 9876543210 if the primary line is busy.",
    "",
    "2. Network Telemetry (Valid IPv4 vs Invalid / Non-IP Values):",
    "Login observed from 192.168.1.45 and gateway 10.0.14.202 (retry via 192.168.1.45).",
    "Diagnostic note: ignore malformed values like 999.450.12.1, 192.168.1.300, and version v1.2.3.4.",
    "",
    "3. KYC Identifiers (Fictional Format Examples):",
    "Applicant PAN: ABCDE1234F (lowercase copy: abcde1234f) | Co-applicant PAN: PQRST5678K",
    "Aadhaar-format reference: 2345 6789 0123 and alternate 4567-8901-2345 (repeat: 2345 6789 0123).",
    "",
    "4. Payment Test Cards (Luhn Validation Check):",
    "Authorized test Visa: 4532-0151-1283-0366 | Backup test Mastercard: 5425 2334 3010 9903",
    "Repeated Visa reference: 4532015112830366",
    "Rejected invalid card checksum (must NOT redact): 4532-0151-1283-0367",
    "Order reference ORD-2026-884120 completed normally with zero exceptions."
  ].join("\n");

  /* ========================================================================
     1. Validation & Modular PII Detection Functions
     ======================================================================== */

  /**
   * Validates a string of digits using the Luhn (mod-10) checksum algorithm.
   * Rejects candidates outside 13-19 digits or composed of identical digits.
   */
  function passesLuhn(digitsOnly) {
    if (typeof digitsOnly !== "string" || !/^\d{13,19}$/.test(digitsOnly)) {
      return false;
    }
    if (/^(\d)\1+$/.test(digitsOnly) || digitsOnly[0] === "0") {
      return false;
    }

    let sum = 0;
    let shouldDouble = false;

    for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
      let digit = digitsOnly.charCodeAt(i) - 48;
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) {
          digit -= 9;
        }
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }

    return sum % 10 === 0;
  }

  /**
   * Detects standard email addresses.
   */
  function detectEmails(text) {
    const regex = /\b[A-Za-z0-9](?:[A-Za-z0-9._%+-]*[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}\b/g;
    const matches = [];
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const localPart = value.split("@")[0];
      if (localPart.includes("..")) {
        continue;
      }
      matches.push({
        category: "EMAIL",
        start: match.index,
        end: match.index + value.length,
        text: value,
        canonical: value.toLowerCase()
      });
    }

    return matches;
  }

  /**
   * Detects Indian mobile phone numbers:
   * - +91 followed by optional space/hyphen and 10-digit mobile ([6-9]...)
   * - 91-prefixed numbers (91-XXXXXXXXXX, 91 XXXXX XXXXX, 91XXXXXXXXXX)
   * - Standalone 10-digit Indian mobile numbers (starting 6-9, optional 5-5 or 3-3-4 grouping)
   */
  function detectPhones(text) {
    const regex = /(?:(?<![\d-])\+91[\s-]?|(?<!\d[- ])(?<!\d)91[\s-])([6-9]\d{9}|[6-9]\d{4}[\s-]\d{5}|[6-9]\d{2}[\s-]\d{3}[\s-]\d{4})(?![\d-])|(?<!\d[- ])(?<!\d)91([6-9]\d{9})(?!\d)|(?<!\d[- ])(?<!\d)([6-9]\d{9}|[6-9]\d{4}[\s-]\d{5}|[6-9]\d{2}[\s-]\d{3}[\s-]\d{4})(?![\d-])/g;
    const matches = [];
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const digits = value.replace(/\D/g, "");
      if (digits.length !== 10 && digits.length !== 12) {
        continue;
      }
      matches.push({
        category: "PHONE",
        start: match.index,
        end: match.index + value.length,
        text: value,
        canonical: digits.slice(-10)
      });
    }

    return matches;
  }

  /**
   * Detects IPv4 addresses and verifies each octet is an integer from 0 to 255
   * without leading zeros on multi-digit octets.
   */
  function detectIPv4(text) {
    const regex = /(?<!\d\.)(?<!\d)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.\d)(?!\d)/g;
    const matches = [];
    let match;

    while ((match = regex.exec(text)) !== null) {
      const idx = match.index;
      const prevChar = idx > 0 ? text[idx - 1] : "";
      // Avoid flagging software version strings such as v1.2.3.4
      if (prevChar === "v" || prevChar === "V") {
        continue;
      }

      const octets = [match[1], match[2], match[3], match[4]];
      const allValid = octets.every((octet) => {
        if (/^0\d+$/.test(octet)) {
          return false;
        }
        const num = Number(octet);
        return Number.isInteger(num) && num >= 0 && num <= 255;
      });

      if (!allValid) {
        continue;
      }

      const value = match[0];
      matches.push({
        category: "IP",
        start: idx,
        end: idx + value.length,
        text: value,
        canonical: octets.map((o) => String(Number(o))).join(".")
      });
    }

    return matches;
  }

  /**
   * Detects Indian PAN format (5 letters, 4 digits, 1 letter, e.g., ABCDE1234F).
   */
  function detectPAN(text) {
    const regex = /(?<![A-Za-z0-9])([A-Za-z]{5}\d{4}[A-Za-z])(?![A-Za-z0-9])/g;
    const matches = [];
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      matches.push({
        category: "PAN",
        start: match.index,
        end: match.index + value.length,
        text: value,
        canonical: value.toUpperCase()
      });
    }

    return matches;
  }

  /**
   * Detects 12-digit Aadhaar-format numbers (with optional space or hyphen 4-4-4 grouping).
   * Format detection does not verify government issuance or VID/Verhoeff validity.
   */
  function detectAadhaar(text) {
    const regex = /(?<!\d[- ])(?<!\d)(\d{4}[ -]\d{4}[ -]\d{4}|\d{12})(?![ -]\d)(?!\d)/g;
    const matches = [];
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const digits = value.replace(/\D/g, "");
      if (digits.length !== 12) {
        continue;
      }
      matches.push({
        category: "AADHAAR",
        start: match.index,
        end: match.index + value.length,
        text: value,
        canonical: digits
      });
    }

    return matches;
  }

  /**
   * Detects 13-19 digit candidate credit card numbers (with optional spaces/hyphens)
   * and strictly enforces Luhn checksum validation.
   */
  function detectCreditCards(text) {
    const regex = /(?<!\d[- ])(?<!\d)((?:\d[ -]?){12,18}\d)(?![ -]\d)(?!\d)/g;
    const matches = [];
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      // Reject date-like patterns such as 2026-11-27 11-47-03
      if (/^\d{4}-\d{2}-\d{2}[ -]\d{2}[ -]\d{2}[ -]\d{2}$/.test(value)) {
        continue;
      }
      const digits = value.replace(/\D/g, "");
      if (!passesLuhn(digits)) {
        continue;
      }
      matches.push({
        category: "CARD",
        start: match.index,
        end: match.index + value.length,
        text: value,
        canonical: digits
      });
    }

    return matches;
  }

  /**
   * Resolves overlapping or duplicate matches deterministically:
   * prefers longer spans first, then higher-specificity category priority.
   */
  function resolveOverlaps(candidates) {
    if (candidates.length === 0) {
      return [];
    }

    const sorted = candidates.slice().sort((a, b) => {
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) {
        return lenDiff;
      }
      const prioDiff = CATEGORY_META[b.category].priority - CATEGORY_META[a.category].priority;
      if (prioDiff !== 0) {
        return prioDiff;
      }
      return a.start - b.start;
    });

    const selected = [];
    for (const candidate of sorted) {
      const overlaps = selected.some(
        (existing) => candidate.start < existing.end && existing.start < candidate.end
      );
      if (!overlaps) {
        selected.push(candidate);
      }
    }

    selected.sort((a, b) => a.start - b.start);
    return selected;
  }

  /**
   * Runs all enabled PII detectors on text and returns non-overlapping matches
   * sorted by original character start position.
   */
  function detectPII(text, enabledCategories) {
    if (!text) {
      return [];
    }

    const enabled = new Set(
      Array.isArray(enabledCategories) && enabledCategories.length > 0
        ? enabledCategories
        : CATEGORY_ORDER
    );

    const candidates = [];
    if (enabled.has("EMAIL")) candidates.push(...detectEmails(text));
    if (enabled.has("CARD")) candidates.push(...detectCreditCards(text));
    if (enabled.has("PAN")) candidates.push(...detectPAN(text));
    if (enabled.has("PHONE")) candidates.push(...detectPhones(text));
    if (enabled.has("IP")) candidates.push(...detectIPv4(text));
    if (enabled.has("AADHAAR")) candidates.push(...detectAadhaar(text));

    return resolveOverlaps(candidates);
  }

  /* ========================================================================
     2. Redaction Engine (Full Mask, Partial Mask, Consistent Pseudonymization)
     ======================================================================== */

  function createPseudonymState() {
    const counters = {};
    CATEGORY_ORDER.forEach((cat) => {
      counters[cat] = 0;
    });
    return {
      counters,
      map: new Map()
    };
  }

  function maskDigitsKeepingLast4(raw) {
    const totalDigits = (raw.match(/\d/g) || []).length;
    const keepFromDigitIndex = Math.max(0, totalDigits - 4);
    let digitCursor = 0;
    let out = "";

    for (let i = 0; i < raw.length; i += 1) {
      const ch = raw[i];
      if (ch >= "0" && ch <= "9") {
        out += digitCursor < keepFromDigitIndex ? "X" : ch;
        digitCursor += 1;
      } else {
        out += ch;
      }
    }
    return out;
  }

  function partialMaskEntity(category, rawText) {
    switch (category) {
      case "EMAIL": {
        const atIndex = rawText.indexOf("@");
        if (atIndex === -1) return "[REDACTED]";
        const local = rawText.slice(0, atIndex);
        const domain = rawText.slice(atIndex + 1);
        let maskedLocal;
        if (local.length <= 1) {
          maskedLocal = "*";
        } else if (local.length === 2) {
          maskedLocal = local[0] + "*";
        } else {
          maskedLocal = local.slice(0, 2) + "*".repeat(local.length - 2);
        }
        return `${maskedLocal}@${domain}`;
      }

      case "PHONE": {
        const digits = rawText.replace(/\D/g, "");
        const last4 = digits.slice(-4);
        return `XXXXXX${last4}`;
      }

      case "CARD":
      case "AADHAAR":
        return maskDigitsKeepingLast4(rawText);

      case "PAN": {
        const upper = rawText.toUpperCase();
        if (upper.length !== 10) return "[REDACTED]";
        return `${upper.slice(0, 2)}XXX${upper.slice(5, 9)}X`;
      }

      case "IP": {
        const parts = rawText.split(".");
        if (parts.length !== 4) return "[REDACTED]";
        return `${parts[0]}.XXX.XXX.XXX`;
      }

      default:
        return "[REDACTED]";
    }
  }

  function getPseudonymPlaceholder(match, pseudonymState) {
    const key = `${match.category}:${match.canonical}`;
    if (pseudonymState.map.has(key)) {
      return pseudonymState.map.get(key);
    }
    pseudonymState.counters[match.category] += 1;
    const numStr = String(pseudonymState.counters[match.category]).padStart(2, "0");
    const placeholder = `${CATEGORY_META[match.category].prefix}_${numStr}`;
    pseudonymState.map.set(key, placeholder);
    return placeholder;
  }

  function getReplacement(match, mode, pseudonymState) {
    if (mode === "full") {
      return "[REDACTED]";
    }
    if (mode === "partial") {
      return partialMaskEntity(match.category, match.text);
    }
    if (mode === "pseudonym") {
      return getPseudonymPlaceholder(match, pseudonymState);
    }
    return "[REDACTED]";
  }

  /**
   * Sanitizes plain text and produces segment lists for both Original and Sanitized
   * views so highlighting remains exact without storing extra copies.
   */
  function sanitizePlainText(text, enabledCategories, mode, pseudonymState) {
    const matches = detectPII(text, enabledCategories);
    const originalSegments = [];
    const sanitizedSegments = [];
    let sanitizedText = "";
    let cursor = 0;

    for (const match of matches) {
      if (match.start > cursor) {
        const plain = text.slice(cursor, match.start);
        originalSegments.push({ type: "text", text: plain });
        sanitizedSegments.push({ type: "text", text: plain });
        sanitizedText += plain;
      }

      const replacement = getReplacement(match, mode, pseudonymState);
      originalSegments.push({
        type: "pii",
        category: match.category,
        text: match.text
      });
      sanitizedSegments.push({
        type: "pii",
        category: match.category,
        text: replacement
      });
      sanitizedText += replacement;
      cursor = match.end;
    }

    if (cursor < text.length) {
      const tail = text.slice(cursor);
      originalSegments.push({ type: "text", text: tail });
      sanitizedSegments.push({ type: "text", text: tail });
      sanitizedText += tail;
    }

    return {
      matches,
      sanitizedText,
      originalSegments,
      sanitizedSegments
    };
  }

  /* ========================================================================
     3. CSV-Aware Parsing & Structure-Preserving Sanitization
     ======================================================================== */

  function detectCsvDelimiter(text) {
    const firstLine = (text.split(/\r?\n/)[0] || "");
    let inQuotes = false;
    const counts = { ",": 0, ";": 0, "\t": 0 };

    for (let i = 0; i < firstLine.length; i += 1) {
      const ch = firstLine[i];
      if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (!inQuotes && Object.prototype.hasOwnProperty.call(counts, ch)) {
        counts[ch] += 1;
      }
    }

    let best = ",";
    let max = -1;
    Object.keys(counts).forEach((delim) => {
      if (counts[delim] > max) {
        max = counts[delim];
        best = delim;
      }
    });
    return max > 0 ? best : ",";
  }

  /**
   * Parses CSV text into an ordered token stream preserving exact delimiters,
   * line endings, and quoted fields.
   */
  function tokenizeCsv(text, delimiter) {
    const tokens = [];
    let i = 0;
    const len = text.length;

    while (i < len) {
      const ch = text[i];

      if (ch === delimiter) {
        tokens.push({ type: "syntax", raw: ch });
        i += 1;
        continue;
      }

      if (ch === "\r" || ch === "\n") {
        let nl = ch;
        if (ch === "\r" && text[i + 1] === "\n") {
          nl = "\r\n";
          i += 2;
        } else {
          i += 1;
        }
        tokens.push({ type: "syntax", raw: nl });
        continue;
      }

      if (ch === '"') {
        const start = i;
        i += 1;
        let value = "";
        let closed = false;

        while (i < len) {
          if (text[i] === '"') {
            if (text[i + 1] === '"') {
              value += '"';
              i += 2;
            } else {
              closed = true;
              i += 1;
              break;
            }
          } else {
            value += text[i];
            i += 1;
          }
        }

        // Consume any trailing characters before next delimiter/newline if malformed
        while (i < len && text[i] !== delimiter && text[i] !== "\r" && text[i] !== "\n") {
          value += text[i];
          i += 1;
        }

        tokens.push({
          type: "cell",
          isQuoted: true,
          closed,
          raw: text.slice(start, i),
          value
        });
        continue;
      }

      const start = i;
      while (i < len && text[i] !== delimiter && text[i] !== "\r" && text[i] !== "\n") {
        i += 1;
      }
      const raw = text.slice(start, i);
      tokens.push({
        type: "cell",
        isQuoted: false,
        closed: true,
        raw,
        value: raw
      });
    }

    return tokens;
  }

  function formatCsvCellText(text, wasQuoted, delimiter) {
    const needsQuote =
      wasQuoted ||
      text.includes(delimiter) ||
      text.includes('"') ||
      text.includes("\n") ||
      text.includes("\r");

    if (!needsQuote) {
      return text;
    }
    return `"${text.replace(/"/g, '""')}"`;
  }

  function sanitizeCsvText(text, enabledCategories, mode, pseudonymState) {
    const delimiter = detectCsvDelimiter(text);
    const tokens = tokenizeCsv(text, delimiter);

    const allMatches = [];
    const originalSegments = [];
    const sanitizedSegments = [];
    let sanitizedText = "";

    for (const token of tokens) {
      if (token.type === "syntax") {
        originalSegments.push({ type: "text", text: token.raw });
        sanitizedSegments.push({ type: "text", text: token.raw });
        sanitizedText += token.raw;
        continue;
      }

      const cellResult = sanitizePlainText(
        token.value,
        enabledCategories,
        mode,
        pseudonymState
      );

      for (const m of cellResult.matches) {
        allMatches.push(m);
      }

      // Render original cell preserving CSV quoting
      if (token.isQuoted) {
        originalSegments.push({ type: "text", text: '"' });
        cellResult.originalSegments.forEach((seg) => {
          originalSegments.push({
            ...seg,
            text: seg.text.replace(/"/g, '""')
          });
        });
        if (token.closed) {
          originalSegments.push({ type: "text", text: '"' });
        }
      } else {
        originalSegments.push(...cellResult.originalSegments);
      }

      // Render sanitized cell preserving CSV quoting & delimiter safety
      const mustQuote =
        token.isQuoted ||
        cellResult.sanitizedText.includes(delimiter) ||
        cellResult.sanitizedText.includes('"') ||
        cellResult.sanitizedText.includes("\n") ||
        cellResult.sanitizedText.includes("\r");

      if (mustQuote) {
        sanitizedSegments.push({ type: "text", text: '"' });
        cellResult.sanitizedSegments.forEach((seg) => {
          sanitizedSegments.push({
            ...seg,
            text: seg.text.replace(/"/g, '""')
          });
        });
        sanitizedSegments.push({ type: "text", text: '"' });
      } else {
        sanitizedSegments.push(...cellResult.sanitizedSegments);
      }

      sanitizedText += formatCsvCellText(
        cellResult.sanitizedText,
        token.isQuoted,
        delimiter
      );
    }

    return {
      matches: allMatches,
      sanitizedText,
      originalSegments,
      sanitizedSegments,
      csvDelimiter: delimiter
    };
  }

  /* ========================================================================
     4. Document Processing & Statistics Builder
     ======================================================================== */

  function processDocument(text, options = {}) {
    const enabledCategories = options.enabledCategories || CATEGORY_ORDER;
    const mode = options.mode || "full";
    const sourceType = options.sourceType || "txt";

    // Always create a fresh pseudonymization map per document evaluation
    // so mappings are deterministic within the document and reset on new/cleared input.
    const pseudonymState = createPseudonymState();

    const result =
      sourceType === "csv"
        ? sanitizeCsvText(text, enabledCategories, mode, pseudonymState)
        : sanitizePlainText(text, enabledCategories, mode, pseudonymState);

    const counts = {};
    const uniqueSets = {};
    CATEGORY_ORDER.forEach((cat) => {
      counts[cat] = 0;
      uniqueSets[cat] = new Set();
    });

    for (const match of result.matches) {
      counts[match.category] += 1;
      uniqueSets[match.category].add(match.canonical);
    }

    const uniqueCounts = {};
    let totalUnique = 0;
    CATEGORY_ORDER.forEach((cat) => {
      uniqueCounts[cat] = uniqueSets[cat].size;
      totalUnique += uniqueCounts[cat];
    });

    return {
      ...result,
      mode,
      sourceType,
      stats: {
        totalDetections: result.matches.length,
        totalRedacted: result.matches.length,
        totalUnique,
        counts,
        uniqueCounts
      }
    };
  }

  function buildSanitizedFilename(originalFilename, sourceType) {
    if (!originalFilename) {
      return sourceType === "csv" ? "pii_shield_sanitized.csv" : "pii_shield_sanitized.txt";
    }
    const lastDot = originalFilename.lastIndexOf(".");
    if (lastDot <= 0) {
      return `${originalFilename}_sanitized.txt`;
    }
    const base = originalFilename.slice(0, lastDot);
    const ext = originalFilename.slice(lastDot);
    return `${base}_sanitized${ext}`;
  }

  const PIIShieldEngine = {
    CATEGORY_ORDER,
    CATEGORY_META,
    MODE_LABELS,
    SAMPLE_DATA,
    passesLuhn,
    detectEmails,
    detectPhones,
    detectIPv4,
    detectPAN,
    detectAadhaar,
    detectCreditCards,
    resolveOverlaps,
    detectPII,
    partialMaskEntity,
    detectCsvDelimiter,
    tokenizeCsv,
    processDocument,
    buildSanitizedFilename
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = PIIShieldEngine;
  }

  /* ========================================================================
     5. Browser UI Controller (Runs only when DOM is available)
     ======================================================================== */

  if (typeof document === "undefined") {
    return;
  }

  const appState = {
    sourceType: "txt", // 'txt' | 'csv'
    originalFilename: "",
    fileSizeBytes: 0,
    lastResult: null
  };

  const els = {
    rawInput: document.getElementById("rawInput"),
    charCountDisplay: document.getElementById("charCountDisplay"),
    loadSampleBtn: document.getElementById("loadSampleBtn"),
    clearBtn: document.getElementById("clearBtn"),
    dropZone: document.getElementById("dropZone"),
    fileInput: document.getElementById("fileInput"),
    fileInfoBar: document.getElementById("fileInfoBar"),
    fileTypeBadge: document.getElementById("fileTypeBadge"),
    fileNameDisplay: document.getElementById("fileNameDisplay"),
    fileSizeDisplay: document.getElementById("fileSizeDisplay"),
    inputErrorBanner: document.getElementById("inputErrorBanner"),
    toggleAllCategoriesBtn: document.getElementById("toggleAllCategoriesBtn"),
    categoryCheckboxes: Array.from(document.querySelectorAll('input[name="piiCategory"]')),
    modeRadios: Array.from(document.querySelectorAll('input[name="redactionMode"]')),
    liveScanToggle: document.getElementById("liveScanToggle"),
    scanBtn: document.getElementById("scanBtn"),
    downloadBtn: document.getElementById("downloadBtn"),
    copySanitizedBtn: document.getElementById("copySanitizedBtn"),
    exportFilenamePreview: document.getElementById("exportFilenamePreview"),
    exportStatusBanner: document.getElementById("exportStatusBanner"),
    originalDiffView: document.getElementById("originalDiffView"),
    sanitizedDiffView: document.getElementById("sanitizedDiffView"),
    originalPaneBadge: document.getElementById("originalPaneBadge"),
    sanitizedPaneBadge: document.getElementById("sanitizedPaneBadge"),
    kpiTotalDetections: document.getElementById("kpiTotalDetections"),
    kpiUniqueEntities: document.getElementById("kpiUniqueEntities"),
    kpiTotalRedacted: document.getElementById("kpiTotalRedacted"),
    kpiActiveMode: document.getElementById("kpiActiveMode"),
    kpiSourceType: document.getElementById("kpiSourceType"),
    countEmail: document.getElementById("countEmail"),
    uniqueEmail: document.getElementById("uniqueEmail"),
    countPhone: document.getElementById("countPhone"),
    uniquePhone: document.getElementById("uniquePhone"),
    countIp: document.getElementById("countIp"),
    uniqueIp: document.getElementById("uniqueIp"),
    countPan: document.getElementById("countPan"),
    uniquePan: document.getElementById("uniquePan"),
    countAadhaar: document.getElementById("countAadhaar"),
    uniqueAadhaar: document.getElementById("uniqueAadhaar"),
    countCard: document.getElementById("countCard"),
    uniqueCard: document.getElementById("uniqueCard"),
    distributionBars: document.getElementById("distributionBars"),
    auditSummaryBox: document.getElementById("auditSummaryBox")
  };

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function getEnabledCategories() {
    return els.categoryCheckboxes
      .filter((cb) => cb.checked)
      .map((cb) => cb.value);
  }

  function getSelectedMode() {
    const selected = els.modeRadios.find((r) => r.checked);
    return selected ? selected.value : "full";
  }

  function showInputError(message) {
    els.inputErrorBanner.textContent = message;
    els.inputErrorBanner.classList.remove("hidden");
  }

  function clearInputError() {
    els.inputErrorBanner.textContent = "";
    els.inputErrorBanner.classList.add("hidden");
  }

  function showExportStatus(message, type) {
    els.exportStatusBanner.className = `alert alert-${type}`;
    els.exportStatusBanner.textContent = message;
  }

  function clearExportStatus() {
    els.exportStatusBanner.className = "alert hidden";
    els.exportStatusBanner.textContent = "";
  }

  function updateCharacterCount() {
    const text = els.rawInput.value;
    const chars = text.length;
    const lines = chars === 0 ? 0 : text.split(/\r\n|\r|\n/).length;
    els.charCountDisplay.textContent = `${chars.toLocaleString()} character${chars === 1 ? "" : "s"} · ${lines.toLocaleString()} line${lines === 1 ? "" : "s"}`;
  }

  function updateExportFilenamePreview() {
    const filename = buildSanitizedFilename(appState.originalFilename, appState.sourceType);
    els.exportFilenamePreview.innerHTML = "";
    const labelText = document.createTextNode("Output file: ");
    const codeEl = document.createElement("code");
    codeEl.textContent = filename;
    els.exportFilenamePreview.appendChild(labelText);
    els.exportFilenamePreview.appendChild(codeEl);
  }

  function renderHighlightedSegments(container, segments, isSanitizedPane, emptyMessage) {
    container.textContent = "";

    if (!segments || segments.length === 0) {
      const emptyEl = document.createElement("div");
      emptyEl.className = "empty-state";
      emptyEl.textContent = emptyMessage;
      container.appendChild(emptyEl);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const seg of segments) {
      if (seg.type === "text") {
        fragment.appendChild(document.createTextNode(seg.text));
      } else {
        const span = document.createElement("span");
        span.className = `pii-token pii-${seg.category}`;
        const label = CATEGORY_META[seg.category].label;
        span.title = isSanitizedPane ? `Sanitized ${label}` : `Detected ${label}`;
        span.textContent = seg.text;
        fragment.appendChild(span);
      }
    }

    container.appendChild(fragment);
  }

  function renderStatistics(result, enabledCategories) {
    const { stats, mode } = result;

    els.kpiTotalDetections.textContent = String(stats.totalDetections);
    els.kpiUniqueEntities.textContent = String(stats.totalUnique);
    els.kpiTotalRedacted.textContent = String(stats.totalRedacted);
    els.kpiActiveMode.textContent = MODE_LABELS[mode] || "Full Mask";
    els.kpiSourceType.textContent = appState.originalFilename
      ? `Source: ${appState.originalFilename} (${appState.sourceType.toUpperCase()})`
      : "Source: Pasted Text";

    const mapping = [
      { key: "EMAIL", countEl: els.countEmail, uniqueEl: els.uniqueEmail },
      { key: "PHONE", countEl: els.countPhone, uniqueEl: els.uniquePhone },
      { key: "IP", countEl: els.countIp, uniqueEl: els.uniqueIp },
      { key: "PAN", countEl: els.countPan, uniqueEl: els.uniquePan },
      { key: "AADHAAR", countEl: els.countAadhaar, uniqueEl: els.uniqueAadhaar },
      { key: "CARD", countEl: els.countCard, uniqueEl: els.uniqueCard }
    ];

    mapping.forEach(({ key, countEl, uniqueEl }) => {
      countEl.textContent = String(stats.counts[key]);
      uniqueEl.textContent = `${stats.uniqueCounts[key]} unique`;
    });

    // Render distribution bars using safe DOM construction
    els.distributionBars.textContent = "";
    const maxCount = Math.max(1, ...CATEGORY_ORDER.map((c) => stats.counts[c]));
    for (const cat of CATEGORY_ORDER) {
      const row = document.createElement("div");
      row.className = "dist-row";

      const label = document.createElement("span");
      label.className = "dist-label";
      label.textContent = CATEGORY_META[cat].label;

      const track = document.createElement("div");
      track.className = "dist-track";

      const fill = document.createElement("div");
      fill.className = "dist-fill";
      fill.style.width = `${Math.round((stats.counts[cat] / maxCount) * 100)}%`;
      fill.style.background = CATEGORY_META[cat].colorVar;
      track.appendChild(fill);

      const val = document.createElement("span");
      val.className = "dist-val";
      val.textContent = String(stats.counts[cat]);

      row.append(label, track, val);
      els.distributionBars.appendChild(row);
    }

    renderAuditSummary(result, enabledCategories);
  }

  function renderAuditSummary(result, enabledCategories) {
    els.auditSummaryBox.textContent = "";
    const text = els.rawInput.value;

    if (!text.trim()) {
      const p = document.createElement("p");
      p.className = "empty-audit";
      p.textContent = "No scan has processed PII yet. Paste text or load sample data to generate a local audit summary.";
      els.auditSummaryBox.appendChild(p);
      return;
    }

    const { stats, mode } = result;
    const overview = document.createElement("p");
    overview.className = "audit-overview";

    if (enabledCategories.length === 0) {
      overview.textContent = "No PII categories are currently enabled. Select at least one category to detect and sanitize sensitive identifiers.";
      els.auditSummaryBox.appendChild(overview);
      return;
    }

    if (stats.totalDetections === 0) {
      overview.textContent = `Scanned ${text.length.toLocaleString()} characters using ${MODE_LABELS[mode]}. No sensitive entities matched the active detectors; ordinary content remains unchanged.`;
      els.auditSummaryBox.appendChild(overview);
    } else {
      overview.textContent = `Detected and sanitized ${stats.totalDetections} sensitive occurrence(s) representing ${stats.totalUnique} unique identifier(s) using ${MODE_LABELS[mode]}. Raw sensitive values are omitted from this audit record.`;
      els.auditSummaryBox.appendChild(overview);

      const list = document.createElement("ul");
      list.className = "audit-list";
      for (const cat of CATEGORY_ORDER) {
        if (stats.counts[cat] > 0) {
          const li = document.createElement("li");
          li.textContent = `${CATEGORY_META[cat].label}: ${stats.counts[cat]} occurrence(s) redacted (${stats.uniqueCounts[cat]} unique)`;
          list.appendChild(li);
        }
      }
      els.auditSummaryBox.appendChild(list);
    }

    const footer = document.createElement("div");
    footer.className = "audit-meta-footer";
    const timeSpan = document.createElement("span");
    timeSpan.textContent = `Processed locally: ${new Date().toLocaleTimeString()}`;
    const scopeSpan = document.createElement("span");
    scopeSpan.textContent = `Active detectors: ${enabledCategories.length}/6`;
    footer.append(timeSpan, scopeSpan);
    els.auditSummaryBox.appendChild(footer);
  }

  function runSanitization() {
    const rawText = els.rawInput.value;
    const enabledCategories = getEnabledCategories();
    const mode = getSelectedMode();

    updateCharacterCount();
    updateExportFilenamePreview();

    if (!rawText) {
      appState.lastResult = null;
      renderHighlightedSegments(
        els.originalDiffView,
        null,
        false,
        "Enter text or load sample data to inspect detected PII entities."
      );
      renderHighlightedSegments(
        els.sanitizedDiffView,
        null,
        true,
        "Sanitized output will appear here automatically."
      );
      els.originalPaneBadge.textContent = "0 entities highlighted";
      els.sanitizedPaneBadge.textContent = `Mode: ${MODE_LABELS[mode]}`;
      renderStatistics(
        {
          matches: [],
          sanitizedText: "",
          mode,
          sourceType: appState.sourceType,
          stats: {
            totalDetections: 0,
            totalRedacted: 0,
            totalUnique: 0,
            counts: { EMAIL: 0, PHONE: 0, IP: 0, PAN: 0, AADHAAR: 0, CARD: 0 },
            uniqueCounts: { EMAIL: 0, PHONE: 0, IP: 0, PAN: 0, AADHAAR: 0, CARD: 0 }
          }
        },
        enabledCategories
      );
      return;
    }

    const effectiveCategories = enabledCategories.length > 0 ? enabledCategories : [];
    const result =
      effectiveCategories.length === 0
        ? {
            matches: [],
            sanitizedText: rawText,
            originalSegments: [{ type: "text", text: rawText }],
            sanitizedSegments: [{ type: "text", text: rawText }],
            mode,
            sourceType: appState.sourceType,
            stats: {
              totalDetections: 0,
              totalRedacted: 0,
              totalUnique: 0,
              counts: { EMAIL: 0, PHONE: 0, IP: 0, PAN: 0, AADHAAR: 0, CARD: 0 },
              uniqueCounts: { EMAIL: 0, PHONE: 0, IP: 0, PAN: 0, AADHAAR: 0, CARD: 0 }
            }
          }
        : processDocument(rawText, {
            enabledCategories: effectiveCategories,
            mode,
            sourceType: appState.sourceType
          });

    appState.lastResult = result;

    renderHighlightedSegments(els.originalDiffView, result.originalSegments, false, "");
    renderHighlightedSegments(els.sanitizedDiffView, result.sanitizedSegments, true, "");

    els.originalPaneBadge.textContent = `${result.stats.totalDetections} entit${result.stats.totalDetections === 1 ? "y" : "ies"} highlighted`;
    els.sanitizedPaneBadge.textContent = `Mode: ${MODE_LABELS[mode]}`;

    renderStatistics(result, effectiveCategories);
  }

  /* ========================================================================
     6. File API Handling (.txt and .csv) & Export via Blob API
     ======================================================================== */

  function handleLocalFile(file) {
    clearInputError();
    clearExportStatus();

    if (!file) {
      return;
    }

    const lowerName = file.name.toLowerCase();
    const isTxt = lowerName.endsWith(".txt");
    const isCsv = lowerName.endsWith(".csv");

    if (!isTxt && !isCsv) {
      showInputError(`Unsupported file "${file.name}". Please upload a .txt or .csv file.`);
      return;
    }

    if (file.size > MAX_FILE_BYTES) {
      showInputError(`File "${file.name}" (${formatBytes(file.size)}) exceeds the 5 MB browser limit.`);
      return;
    }

    const reader = new FileReader();

    reader.onload = function (event) {
      const content = typeof event.target.result === "string" ? event.target.result : "";

      if (content.includes("\u0000")) {
        showInputError(`File "${file.name}" contains binary null bytes and cannot be processed as plain text.`);
        return;
      }

      appState.sourceType = isCsv ? "csv" : "txt";
      appState.originalFilename = file.name;
      appState.fileSizeBytes = file.size;

      els.fileTypeBadge.textContent = isCsv ? "CSV" : "TXT";
      els.fileNameDisplay.textContent = file.name;
      els.fileSizeDisplay.textContent = formatBytes(file.size);
      els.fileInfoBar.classList.remove("hidden");

      els.rawInput.value = content;
      runSanitization();

      if (file.size === 0 || content.length === 0) {
        showInputError(`File "${file.name}" is empty (0 bytes). Paste text or choose another file.`);
      }
    };

    reader.onerror = function () {
      showInputError(`Unable to read "${file.name}". Check file permissions or encoding and try again.`);
    };

    reader.readAsText(file, "UTF-8");
  }

  function downloadSanitizedFile() {
    clearExportStatus();

    if (!els.rawInput.value.trim()) {
      showExportStatus("Nothing to download yet. Paste text, upload a file, or load sample data first.", "error");
      return;
    }

    // Always re-run sanitization right before export to ensure sanitizedText is fresh
    runSanitization();

    const sanitizedText = appState.lastResult ? appState.lastResult.sanitizedText : "";
    const outFilename = buildSanitizedFilename(appState.originalFilename, appState.sourceType);
    const mimeType = appState.sourceType === "csv" ? "text/csv;charset=utf-8" : "text/plain;charset=utf-8";

    const blob = new Blob([sanitizedText], { type: mimeType });
    const url = URL.createObjectURL(blob);

    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = outFilename;
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);

    setTimeout(() => URL.revokeObjectURL(url), 1000);

    showExportStatus(
      `Downloaded "${outFilename}" locally (${appState.lastResult.stats.totalRedacted} occurrence(s) sanitized).`,
      "success"
    );
  }

  async function copySanitizedOutput() {
    clearExportStatus();
    if (!els.rawInput.value.trim()) {
      showExportStatus("No sanitized text available to copy.", "error");
      return;
    }

    runSanitization();
    const sanitizedText = appState.lastResult ? appState.lastResult.sanitizedText : "";

    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(sanitizedText);
        showExportStatus("Sanitized output copied to clipboard.", "info");
      } else {
        showExportStatus("Clipboard API unavailable in this context; use Download Sanitized File instead.", "error");
      }
    } catch (_) {
      showExportStatus("Unable to copy to clipboard. Use Download Sanitized File instead.", "error");
    }
  }

  function clearWorkspace() {
    els.rawInput.value = "";
    els.fileInput.value = "";
    appState.sourceType = "txt";
    appState.originalFilename = "";
    appState.fileSizeBytes = 0;
    appState.lastResult = null;
    els.fileInfoBar.classList.add("hidden");
    els.fileNameDisplay.textContent = "";
    els.fileSizeDisplay.textContent = "";
    clearInputError();
    clearExportStatus();
    runSanitization();
  }

  /* ========================================================================
     7. Event Wiring
     ======================================================================== */

  els.rawInput.addEventListener("input", () => {
    clearInputError();
    clearExportStatus();
    // If user clears pasted file text manually, keep sourceType unless empty
    updateCharacterCount();
    if (els.liveScanToggle.checked) {
      runSanitization();
    }
  });

  els.loadSampleBtn.addEventListener("click", () => {
    clearInputError();
    clearExportStatus();
    els.fileInput.value = "";
    appState.sourceType = "txt";
    appState.originalFilename = "";
    appState.fileSizeBytes = 0;
    els.fileInfoBar.classList.add("hidden");
    els.rawInput.value = SAMPLE_DATA;
    runSanitization();
  });

  els.clearBtn.addEventListener("click", clearWorkspace);

  els.scanBtn.addEventListener("click", () => {
    clearExportStatus();
    runSanitization();
  });

  els.downloadBtn.addEventListener("click", downloadSanitizedFile);
  els.copySanitizedBtn.addEventListener("click", copySanitizedOutput);

  els.modeRadios.forEach((radio) => {
    radio.addEventListener("change", () => {
      clearExportStatus();
      runSanitization();
    });
  });

  els.categoryCheckboxes.forEach((cb) => {
    cb.addEventListener("change", () => {
      clearExportStatus();
      if (els.liveScanToggle.checked) {
        runSanitization();
      }
    });
  });

  els.toggleAllCategoriesBtn.addEventListener("click", () => {
    const allChecked = els.categoryCheckboxes.every((cb) => cb.checked);
    els.categoryCheckboxes.forEach((cb) => {
      cb.checked = !allChecked;
    });
    runSanitization();
  });

  // Dropzone & File Input Events
  els.dropZone.addEventListener("click", () => els.fileInput.click());
  els.dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      els.fileInput.click();
    }
  });

  els.fileInput.addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) {
      handleLocalFile(file);
    }
  });

  els.dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.dropZone.classList.add("drag-over");
  });

  els.dropZone.addEventListener("dragleave", () => {
    els.dropZone.classList.remove("drag-over");
  });

  els.dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    els.dropZone.classList.remove("drag-over");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) {
      handleLocalFile(file);
    }
  });

  // Initial render
  runSanitization();
})(typeof window !== "undefined" ? window : globalThis);
