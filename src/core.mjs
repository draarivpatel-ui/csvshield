/**
 * csvshield core. Zero dependencies, pure ECMAScript.
 *
 * This module is intentionally import-free so a tiny deterministic transform
 * can produce the CommonJS build without a bundler or any external package.
 */

export const VERSION = '1.2.0';

const DEFAULT_PREFIX = "'";
const DEFAULT_DELIMITER = ',';
const DEFAULT_EOL = '\r\n';

const DEFAULT_MAX_ROWS = 10000;
const DEFAULT_MAX_COLUMNS = 100;
const DEFAULT_MAX_CELL_BYTES = 100000;
const DEFAULT_MAX_TOTAL_BYTES = 5000000;

const MODES = new Set(['prefix', 'strip', 'reject', 'preserve-numbers']);
// The last four are the full-width forms, which Excel reads as formulas in some
// locales. OWASP lists them.
const TRIGGERS = new Set(['=', '+', '-', '@', '\t', '\r', '\n', '|', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20']);
const DANGEROUS_HEADERS = new Set(['__proto__', 'constructor', 'prototype']);

/** @typedef {'prefix' | 'strip' | 'reject' | 'preserve-numbers'} PolicyMode */

export class CsvShieldError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'CsvShieldError';
    this.code = details.code || 'ERR_CSV_GENERIC';
    const fields = ['row', 'col', 'header', 'rule', 'trigger', 'preview', 'limit', 'value'];
    for (const key of fields) {
      if (details[key] !== undefined) this[key] = details[key];
    }
    if (typeof Error.captureStackTrace === 'function') {
      Error.captureStackTrace(this, CsvShieldError);
    }
  }

  toJSON() {
    const out = { name: this.name, code: this.code, message: this.message };
    const fields = ['row', 'col', 'header', 'rule', 'trigger', 'preview', 'limit', 'value'];
    for (const key of fields) {
      if (this[key] !== undefined) out[key] = this[key];
    }
    return out;
  }
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function assertOptions(options, label = 'options') {
  if (options === undefined) return;
  if (!isObject(options)) {
    throw new CsvShieldError(`${label} must be a plain object`, { code: 'ERR_CSV_OPTION' });
  }
  if (options.mode !== undefined && !MODES.has(options.mode)) {
    throw new CsvShieldError(`Unknown policy mode: ${String(options.mode)}`, { code: 'ERR_CSV_OPTION' });
  }
  if (options.prefix !== undefined) {
    if (typeof options.prefix !== 'string' || options.prefix.length === 0) {
      throw new CsvShieldError('prefix must be a non-empty string', { code: 'ERR_CSV_OPTION' });
    }
    if (isUnsafePrefix(options.prefix)) {
      throw new CsvShieldError('prefix must not begin with a formula trigger or an ignorable character', {
        code: 'ERR_CSV_OPTION',
      });
    }
  }
  if (options.delimiter !== undefined) {
    const d = options.delimiter;
    if (typeof d !== 'string' || d.length !== 1 || d === '"' || d === '\r' || d === '\n' || d === '﻿') {
      throw new CsvShieldError('delimiter must be one character and cannot be a quote, CR, LF or BOM', {
        code: 'ERR_CSV_OPTION',
      });
    }
  }
  for (const key of ['maxRows', 'maxColumns', 'maxCellBytes', 'maxTotalBytes']) {
    if (options[key] !== undefined && (!Number.isSafeInteger(options[key]) || options[key] < 1)) {
      throw new CsvShieldError(`${key} must be a positive safe integer`, { code: 'ERR_CSV_OPTION' });
    }
  }
  if (options.onDangerousHeader !== undefined && !['throw', 'skip', 'prefix'].includes(options.onDangerousHeader)) {
    throw new CsvShieldError('onDangerousHeader must be throw, skip or prefix', { code: 'ERR_CSV_OPTION' });
  }
  if (options.onDuplicateHeader !== undefined && !['last', 'first', 'skip', 'throw'].includes(options.onDuplicateHeader)) {
    throw new CsvShieldError('onDuplicateHeader must be last, first, skip or throw', { code: 'ERR_CSV_OPTION' });
  }
}

function readLimit(value, fallback) {
  return value === undefined ? fallback : value;
}

function normalizeMode(options) {
  return options.mode === undefined ? 'prefix' : options.mode;
}

function preserveNumbersEnabled(options) {
  return options.preserveNumbers === true || normalizeMode(options) === 'preserve-numbers';
}

function prefixOf(options) {
  return options.prefix === undefined ? DEFAULT_PREFIX : options.prefix;
}

function delimiterOf(options) {
  return options.delimiter === undefined ? DEFAULT_DELIMITER : options.delimiter;
}

function byteLength(text) {
  return Buffer.byteLength(text, 'utf8');
}

function coerce(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'symbol') return String(value);
  if (typeof value === 'object' || typeof value === 'function') {
    throw new CsvShieldError('Cell values must be primitives', { code: 'ERR_CSV_OPTION' });
  }
  return String(value);
}

function escapePreviewChar(ch) {
  const cp = ch.codePointAt(0);
  if (ch === '\t') return '\\t';
  if (ch === '\r') return '\\r';
  if (ch === '\n') return '\\n';
  if (ch === '\0') return '\\0';
  if (ch === '\\') return '\\\\';
  if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp === 0xad || cp === 0xfeff ||
      (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069)) {
    return `\\u${cp.toString(16).padStart(4, '0')}`;
  }
  return ch;
}

function previewOf(text, max = 48) {
  const src = typeof text === 'string' ? text : String(text);
  let out = '';
  for (const ch of src.slice(0, max)) out += escapePreviewChar(ch);
  return src.length > max ? `${out}...` : out;
}

function isObfuscation(ch) {
  if (TRIGGERS.has(ch)) return false;
  const cp = ch.codePointAt(0);
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return true;
  if (cp === 0x20 || cp === 0xa0 || cp === 0x1680) return true;
  if (cp >= 0x2000 && cp <= 0x200f) return true;
  if (cp >= 0x2028 && cp <= 0x202f) return true;
  if (cp === 0x205f || cp === 0x2060 || cp === 0x3000 || cp === 0xfeff || cp === 0xffa0) return true;
  if (cp >= 0x2061 && cp <= 0x2064) return true;
  if (cp >= 0x2066 && cp <= 0x2069) return true;
  if (cp === 0x034f || cp === 0x061c || cp === 0x115f || cp === 0x1160 || cp === 0x180e || cp === 0x3164 || cp === 0xad) return true;
  return false;
}

/** The neutralizer prefix must not itself be ignorable or start a formula. */
function isUnsafePrefix(prefix) {
  const ch = String.fromCodePoint(prefix.codePointAt(0));
  return TRIGGERS.has(ch) || isObfuscation(ch);
}

const SAFE_NEGATIVE = /^-(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

function isSafeNegativeNumber(text) {
  if (typeof text !== 'string' || !SAFE_NEGATIVE.test(text)) return false;
  const value = Number(text);
  return Number.isFinite(value) && value < 0;
}

function lineSegments(text) {
  const segments = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch !== '\r' && ch !== '\n') continue;
    let separator = ch;
    if (ch === '\r' && text[i + 1] === '\n') {
      separator = '\r\n';
      i++;
    }
    segments.push({ text: text.slice(start, i + 1 - separator.length), separator });
    start = i + 1;
  }
  segments.push({ text: text.slice(start), separator: '' });
  return segments;
}

/**
 * Find the first trigger on a segment after skipping obfuscation characters.
 * Returns null, or { index, trigger, obfuscated }.
 */
function firstTrigger(segment) {
  let i = 0;
  let obfuscated = false;
  while (i < segment.length && isObfuscation(segment[i])) {
    obfuscated = true;
    i++;
  }
  if (i >= segment.length || !TRIGGERS.has(segment[i])) return null;
  return { index: i, trigger: segment[i], obfuscated };
}

/**
 * Analyze one raw cell. Internal findings carry the segment index so the
 * sanitizer can rewrite exactly the affected line.
 */
function analyzeCell(raw, options) {
  const text = coerce(raw);
  if (preserveNumbersEnabled(options) && isSafeNegativeNumber(text)) {
    return { text, safe: true, findings: [] };
  }
  const segments = lineSegments(text);
  const findings = [];
  let preview = null;
  for (let line = 0; line < segments.length; line++) {
    const hit = firstTrigger(segments[line].text);
    if (!hit) continue;
    let rule;
    if (line > 0) rule = 'embedded-formula';
    else if (hit.obfuscated) rule = 'obfuscated-trigger';
    else rule = 'leading-trigger';
    if (preview === null) preview = previewOf(text);
    findings.push({
      line,
      index: hit.index,
      rule,
      trigger: hit.trigger,
      preview,
      obfuscated: hit.obfuscated,
    });
  }
  return { text, safe: findings.length === 0, findings };
}

function rejectFinding(finding, options) {
  const mode = normalizeMode(options);
  return new CsvShieldError(
    `Formula injection trigger ${JSON.stringify(finding.trigger)} detected (${finding.rule})`,
    {
      code: 'ERR_CSV_FORMULA',
      row: finding.row,
      col: finding.col,
      header: finding.header === undefined ? null : finding.header,
      rule: finding.rule,
      trigger: finding.trigger,
      preview: finding.preview,
      mode,
    },
  );
}

function neutralizeSegment(segment, mode, prefix) {
  let text = segment;
  for (;;) {
    const hit = firstTrigger(text);
    if (!hit) return text;
    if (mode === 'strip') {
      text = text.slice(hit.index + 1);
    } else {
      return prefix + text;
    }
  }
}

function applyMode(text, findings, options, mode) {
  const segments = lineSegments(text);
  const affected = new Set(findings.map((finding) => finding.line));
  const prefix = prefixOf(options);
  let out = '';
  for (let i = 0; i < segments.length; i++) {
    out += affected.has(i) ? neutralizeSegment(segments[i].text, mode, prefix) : segments[i].text;
    out += segments[i].separator;
  }
  return out;
}

export function sanitizeCell(value, options = {}) {
  assertOptions(options);
  const result = analyzeCell(value, options);
  if (result.safe) return result.text;
  const mode = normalizeMode(options);
  if (mode === 'reject') throw rejectFinding(result.findings[0], options);
  return applyMode(result.text, result.findings, options, mode);
}

function decodeInput(input) {
  if (typeof input === 'string') return input;
  if (input instanceof Uint8Array) {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(input);
    } catch {
      throw new CsvShieldError('Input is not valid UTF-8', { code: 'ERR_CSV_ENCODING' });
    }
  }
  throw new CsvShieldError('CSV input must be a string or Uint8Array', { code: 'ERR_CSV_OPTION' });
}

function limitError(limit, value, row, col) {
  return new CsvShieldError(`CSV limit exceeded: ${limit} (${value})`, {
    code: 'ERR_CSV_LIMIT', limit, value, row, col,
  });
}

function parseError(message, index) {
  return new CsvShieldError(`CSV parse error at index ${index}: ${message}`, {
    code: 'ERR_CSV_PARSE', value: index,
  });
}

function parseRows(text, cfg) {
  if (text.length === 0) return [];
  const rows = [];
  let row = [];
  let field = '';
  let pending = false;
  let inQuotes = false;
  let fieldWasQuoted = false;
  let afterQuote = false;
  let i = 0;

  const pushField = () => {
    if (row.length + 1 > cfg.maxColumns) throw limitError('maxColumns', cfg.maxColumns, rows.length + 1, row.length + 1);
    const size = byteLength(field);
    if (size > cfg.maxCellBytes) throw limitError('maxCellBytes', cfg.maxCellBytes, rows.length + 1, row.length + 1);
    row.push(field);
    field = '';
    pending = false;
    fieldWasQuoted = false;
    afterQuote = false;
  };

  const pushRow = () => {
    if (rows.length + 1 > cfg.maxRows) throw limitError('maxRows', cfg.maxRows, rows.length + 1, 1);
    if (cfg.skipEmptyLines && row.length === 1 && row[0] === '') {
      row = [];
      return;
    }
    rows.push(row);
    row = [];
  };

  const endRow = () => {
    pushField();
    pushRow();
  };

  while (i < text.length) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          pending = true;
          i += 2;
          continue;
        }
        inQuotes = false;
        afterQuote = true;
        pending = true;
        i++;
        continue;
      }
      field += ch;
      pending = true;
      i++;
      continue;
    }

    if (afterQuote) {
      if (ch === cfg.delimiter) {
        pushField();
        i++;
        continue;
      }
      if (ch === '\r' || ch === '\n') {
        endRow();
        i += ch === '\r' && text[i + 1] === '\n' ? 2 : 1;
        continue;
      }
      if (cfg.relaxed && (ch === ' ' || ch === '\t')) {
        i++;
        continue;
      }
      throw parseError('Unexpected character after closing quote', i);
    }

    if (ch === '"' && field === '' && !fieldWasQuoted) {
      inQuotes = true;
      fieldWasQuoted = true;
      pending = true;
      i++;
      continue;
    }
    if (ch === '"' && field !== '') {
      throw parseError('Unexpected quote inside unquoted field', i);
    }
    if (ch === cfg.delimiter) {
      pushField();
      i++;
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      endRow();
      i += ch === '\r' && text[i + 1] === '\n' ? 2 : 1;
      continue;
    }
    field += ch;
    pending = true;
    i++;
  }

  if (inQuotes) throw parseError('Unterminated quoted field', i);
  if (pending || row.length > 0) endRow();
  return rows;
}

function buildConfig(options) {
  assertOptions(options);
  return {
    delimiter: delimiterOf(options),
    maxRows: readLimit(options.maxRows, DEFAULT_MAX_ROWS),
    maxColumns: readLimit(options.maxColumns, DEFAULT_MAX_COLUMNS),
    maxCellBytes: readLimit(options.maxCellBytes, DEFAULT_MAX_CELL_BYTES),
    maxTotalBytes: readLimit(options.maxTotalBytes, DEFAULT_MAX_TOTAL_BYTES),
    hasHeader: options.hasHeader === true,
    sanitize: options.sanitize !== false,
    mode: normalizeMode(options),
    prefix: prefixOf(options),
    preserveNumbers: preserveNumbersEnabled(options),
    stripBom: options.stripBom !== false,
    relaxed: options.relaxed === true,
    skipEmptyLines: options.skipEmptyLines === true,
    strictColumns: options.strictColumns === true,
    onDangerousHeader: options.onDangerousHeader === undefined ? 'throw' : options.onDangerousHeader,
    onDuplicateHeader: options.onDuplicateHeader === undefined ? 'last' : options.onDuplicateHeader,
  };
}

function readCsv(input, options) {
  const cfg = buildConfig(options);
  let text = decodeInput(input);
  const size = byteLength(text);
  if (size > cfg.maxTotalBytes) throw limitError('maxTotalBytes', cfg.maxTotalBytes);
  if (cfg.stripBom && text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return { cfg, rows: parseRows(text, cfg) };
}

function sanitizeRaw(raw, cfg, row, col, header) {
  if (!cfg.sanitize) return raw;
  const result = analyzeCell(raw, cfg);
  if (result.safe) return result.text;
  if (cfg.mode === 'reject') {
    throw rejectFinding({ ...result.findings[0], row, col, header: header ?? null }, cfg);
  }
  return applyMode(result.text, result.findings, cfg, cfg.mode);
}

function dangerousHeader(name, cfg, row) {
  if (!DANGEROUS_HEADERS.has(name)) return { action: 'keep', name };
  if (cfg.onDangerousHeader === 'throw') {
    throw new CsvShieldError(`Blocked prototype-pollution header: ${name}`, {
      code: 'ERR_CSV_PROTOTYPE', row, header: name, trigger: name, preview: previewOf(name),
    });
  }
  if (cfg.onDangerousHeader === 'skip') return { action: 'skip', name };
  return { action: 'keep', name: cfg.prefix + name };
}

export function parseSafeCsv(input, options = {}) {
  const { cfg, rows } = readCsv(input, options);
  if (rows.length === 0) return [];
  if (rows.length > cfg.maxRows) throw limitError('maxRows', cfg.maxRows);

  const headerRow = cfg.hasHeader ? rows[0] : null;
  let headers = null;
  let keep = null;

  if (headerRow) {
    headers = [];
    keep = [];
    const seen = new Map();
    for (let col = 0; col < headerRow.length; col++) {
      const raw = sanitizeRaw(headerRow[col], cfg, 1, col + 1, null);
      const decision = dangerousHeader(raw, cfg, 1);
      if (decision.action === 'skip') continue;
      const name = decision.name;
      const prior = seen.get(name);
      if (prior !== undefined) {
        if (cfg.onDuplicateHeader === 'throw') {
          throw new CsvShieldError(`Duplicate header: ${name}`, {
            code: 'ERR_CSV_HEADER', row: 1, col: col + 1, header: name, trigger: name,
          });
        }
        if (cfg.onDuplicateHeader === 'skip') continue;
        if (cfg.onDuplicateHeader === 'first') continue;
        headers[prior] = name;
        keep[prior] = col;
        continue;
      }
      seen.set(name, headers.length);
      headers.push(name);
      keep.push(col);
    }
  }

  const start = cfg.hasHeader ? 1 : 0;
  const out = [];
  for (let r = start; r < rows.length; r++) {
    const source = rows[r];
    const rowNumber = r + 1;
    if (cfg.strictColumns && headers && source.length !== headerRow.length) {
      throw new CsvShieldError('Row column count does not match header', {
        code: 'ERR_CSV_COLUMNS', row: rowNumber, value: source.length,
      });
    }
    if (cfg.hasHeader) {
      const record = Object.create(null);
      for (let h = 0; h < headers.length; h++) {
        const sourceIndex = keep[h];
        if (sourceIndex >= source.length) continue;
        record[headers[h]] = sanitizeRaw(source[sourceIndex], cfg, rowNumber, sourceIndex + 1, headers[h]);
      }
      out.push(record);
    } else {
      const record = [];
      for (let c = 0; c < source.length; c++) {
        record.push(sanitizeRaw(source[c], cfg, rowNumber, c + 1, null));
      }
      out.push(record);
    }
  }

  if (cfg.hasHeader && cfg.strictColumns === false) {
    // Extra columns beyond the header are intentionally ignored in object mode.
  }
  return out;
}

export function inspectCsv(input, options = {}) {
  const inspectOptions = { ...options, sanitize: false, onDangerousHeader: 'skip' };
  const { cfg, rows } = readCsv(input, inspectOptions);
  const findings = [];
  let headers = null;

  if (cfg.hasHeader && rows.length > 0) {
    headers = [];
    for (let col = 0; col < rows[0].length; col++) {
      const name = rows[0][col];
      if (DANGEROUS_HEADERS.has(name)) {
        findings.push({
          row: 1,
          col: col + 1,
          header: null,
          rule: 'prototype-pollution',
          trigger: name,
          preview: previewOf(name),
        });
      }
      const analysis = analyzeCell(name, cfg);
      for (const finding of analysis.findings) {
        findings.push({
          row: 1,
          col: col + 1,
          header: null,
          rule: finding.rule,
          trigger: finding.trigger,
          preview: finding.preview,
        });
      }
      headers.push(name);
    }
  }

  const start = cfg.hasHeader ? 1 : 0;
  for (let r = start; r < rows.length; r++) {
    const rowNumber = r + 1;
    const source = rows[r];
    for (let c = 0; c < source.length; c++) {
      const analysis = analyzeCell(source[c], cfg);
      for (const finding of analysis.findings) {
        findings.push({
          row: rowNumber,
          col: c + 1,
          header: headers ? headers[c] ?? null : null,
          rule: finding.rule,
          trigger: finding.trigger,
          preview: finding.preview,
        });
      }
    }
  }

  return { safe: findings.length === 0, findings };
}

function serializeField(value, cfg) {
  const text = String(value);
  if (text.charCodeAt(0) === 0xfeff || text.includes('"') || text.includes(cfg.delimiter) || text.includes('\r') || text.includes('\n')) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function stringifySafeCsv(rows, options = {}) {
  assertOptions(options);
  if (!Array.isArray(rows)) {
    throw new CsvShieldError('rows must be an array', { code: 'ERR_CSV_OPTION' });
  }
  const cfg = {
    delimiter: delimiterOf(options),
    eol: options.eol === undefined ? DEFAULT_EOL : options.eol,
    bom: options.bom === true,
    trailingEol: options.trailingEol !== false,
    maxRows: readLimit(options.maxRows, DEFAULT_MAX_ROWS),
    maxColumns: readLimit(options.maxColumns, DEFAULT_MAX_COLUMNS),
    maxCellBytes: readLimit(options.maxCellBytes, DEFAULT_MAX_CELL_BYTES),
    maxTotalBytes: readLimit(options.maxTotalBytes, DEFAULT_MAX_TOTAL_BYTES),
    mode: normalizeMode(options),
    prefix: prefixOf(options),
    preserveNumbers: preserveNumbersEnabled(options),
    columns: options.columns,
    sanitize: options.sanitize !== false,
    onDangerousHeader: options.onDangerousHeader === undefined ? 'throw' : options.onDangerousHeader,
  };
  if (cfg.eol !== '\n' && cfg.eol !== '\r\n') {
    throw new CsvShieldError('eol must be \\n or \\r\\n', { code: 'ERR_CSV_OPTION' });
  }
  if (cfg.columns !== undefined && (!Array.isArray(cfg.columns) || cfg.columns.some((c) => typeof c !== 'string'))) {
    throw new CsvShieldError('columns must be an array of strings', { code: 'ERR_CSV_OPTION' });
  }

  let matrix = [];
  const first = rows[0];
  let sourceKeys = null;

  if (cfg.columns !== undefined) {
    sourceKeys = cfg.columns;
  } else if (first && isObject(first)) {
    sourceKeys = Object.keys(first);
  }

  const lines = [];
  if (sourceKeys) {
    const headerEntries = [];
    for (const key of sourceKeys) {
      let name = cfg.sanitize ? sanitizeCell(key, cfg) : coerce(key);
      if (DANGEROUS_HEADERS.has(name)) {
        if (cfg.onDangerousHeader === 'throw') {
          throw new CsvShieldError(`Blocked prototype-pollution header: ${name}`, {
            code: 'ERR_CSV_PROTOTYPE', row: 1, header: name, trigger: name,
          });
        }
        if (cfg.onDangerousHeader === 'skip') continue;
        name = cfg.prefix + name;
      }
      const size = byteLength(name);
      if (size > cfg.maxCellBytes) throw limitError('maxCellBytes', cfg.maxCellBytes, 1, headerEntries.length + 1);
      headerEntries.push({ key, name });
    }
    if (headerEntries.length > cfg.maxColumns) throw limitError('maxColumns', cfg.maxColumns, 1, 1);
    matrix = rows.map((record) => headerEntries.map(({ key }) => {
      const present = record && typeof record === 'object' && Object.prototype.hasOwnProperty.call(record, key);
      const value = present ? record[key] : '';
      return value === undefined || value === null ? '' : value;
    }));
    lines.push(headerEntries.map(({ name }) => serializeField(name, cfg)).join(cfg.delimiter));
  } else {
    matrix = rows.map((row) => (Array.isArray(row) ? row : [row]));
  }

  for (let r = 0; r < matrix.length; r++) {
    if (lines.length >= cfg.maxRows) throw limitError('maxRows', cfg.maxRows, r + 1, 1);
    const row = matrix[r];
    if (row.length > cfg.maxColumns) throw limitError('maxColumns', cfg.maxColumns, r + 1, 1);
    const cells = row.map((raw, c) => {
      const value = cfg.sanitize ? sanitizeCell(raw, cfg) : coerce(raw);
      const size = byteLength(value);
      if (size > cfg.maxCellBytes) throw limitError('maxCellBytes', cfg.maxCellBytes, r + 1, c + 1);
      // An empty line at the very end would be lost when the text is read again.
      const lost = row.length === 1 && value === '' && r === matrix.length - 1 && (lines.length === 0 || !cfg.trailingEol);
      return lost ? '""' : serializeField(value, cfg);
    });
    lines.push(cells.join(cfg.delimiter));
  }

  let out = lines.join(cfg.eol);
  if (out.length > 0 && cfg.trailingEol) out += cfg.eol;
  if (cfg.bom) out = '﻿' + out;
  if (byteLength(out) > cfg.maxTotalBytes) throw limitError('maxTotalBytes', cfg.maxTotalBytes);
  return out;
}

export function isSafeNegativeNumberValue(value) {
  return isSafeNegativeNumber(coerce(value));
}

export function findCsvTriggers(value, options = {}) {
  assertOptions(options);
  const result = analyzeCell(value, options);
  return result.findings.map((finding) => ({
    rule: finding.rule,
    trigger: finding.trigger,
    preview: finding.preview,
  }));
}
