import {
  createEmptyVault,
  deriveDicomShiftDays,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface WfdbInspectResult {
  recordName: string;
  numSignals: number;
  samplingFrequencyHz: number;
  numSamples: number;
  baseTime: string;
  baseDate: string;
  signals: string[];
  signalFiles: string[];
  commentLines: number;
}

export interface WfdbPhiFinding {
  region: "record" | "signal" | "comment";
  key: string;
  severity: Severity;
  action: "replaced" | "date-shifted" | "scrubbed";
  maskedValue: string;
  detail: string;
}

export interface WfdbScanResult {
  header: WfdbInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: WfdbPhiFinding[];
}

export interface WfdbDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  anonymizeFilenames?: boolean;
}

export interface WfdbDeidentifyResult {
  outputText: string;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findingsCount: number;
  modifiedFields: number;
  headerBefore: WfdbInspectResult;
  headerAfter: WfdbInspectResult;
  signalCountPreserved: boolean;
  samplingFrequencyPreserved: boolean;
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder();
const utf8Encoder = new TextEncoder();

const COMMENT_PHI_KEY_RE =
  /^#\s*(patient(?:\s+name|\s+id)?|subject(?:\s+name|\s+id)?|name|dob|birth\s*date|date\s+of\s+birth|mrn|medical\s+record|age|sex|physician|clinician|doctor|technician|hospital|institution|site|clinic|admission(?:\s*date)?|discharge(?:\s*date)?|phone|email|address)\s*:\s*(.+)$/i;

const DATE_SLASH_RE = /^(\d{2})\/(\d{2})\/(\d{4})$/;
const DATE_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const SAFE_ANONYMOUS_RECORD_RE = /^(?:anon|sub-anon)[a-z0-9_-]*$/i;

function scrubOpts(profile: DicomProfile, shiftDays = 0) {
  return {
    profile,
    shiftDays,
    capAgeOver89: true,
    referenceYear: new Date().getUTCFullYear(),
  };
}

function isPlaceholderValue(val: string): boolean {
  const upper = val.trim().toUpperCase();
  return (
    !upper ||
    upper === "[REDACTED]" ||
    upper === "ANONYMOUS" ||
    upper === "[ANON]" ||
    upper === "90+"
  );
}

function hasPhiInIdentifier(token: string): boolean {
  const trimmed = token.trim();
  if (!trimmed || SAFE_ANONYMOUS_RECORD_RE.test(trimmed)) return false;
  if (/^sub-anon_[a-z0-9_-]+\.dat$/i.test(trimmed)) return false;
  if (/(?:19|20)\d{6}/.test(trimmed)) return true;
  if (/(?:pat|subj|mrn|ecg_?pat)/i.test(trimmed)) return true;
  return false;
}

function toCompactDate(raw: string): string | null {
  const slash = raw.trim().match(DATE_SLASH_RE);
  if (slash) return `${slash[3]}${slash[2]}${slash[1]}`;
  const iso = raw.trim().match(DATE_ISO_RE);
  if (iso) return `${iso[1]}${iso[2]}${iso[3]}`;
  return null;
}

function fromCompactDate(compact: string, slashFormat: boolean): string {
  const y = compact.slice(0, 4);
  const m = compact.slice(4, 6);
  const d = compact.slice(6, 8);
  return slashFormat ? `${d}/${m}/${y}` : `${y}-${m}-${d}`;
}

function isSafeDate(raw: string): boolean {
  const trimmed = raw.trim();
  return !trimmed || trimmed === "01/01/1900" || trimmed === "1900-01-01";
}

function transformBaseDate(
  rawDate: string,
  profile: DicomProfile,
  shiftDays: number,
  seedSalt: string,
): string {
  const compact = toCompactDate(rawDate);
  if (!compact) return rawDate;
  const isSlash = DATE_SLASH_RE.test(rawDate.trim());
  if (profile === "retain-dates-shifted") {
    const shifted = shiftDicomDate(compact, shiftDays || deriveDicomShiftDays(seedSalt, compact));
    return fromCompactDate(shifted, isSlash);
  }
  return fromCompactDate("19000101", isSlash);
}

interface ParsedRecordLine {
  recordName: string;
  numSignals: number;
  samplingFrequencyHz: number;
  numSamples: number;
  baseTime: string;
  baseDate: string;
  tokens: string[];
}

function parseRecordLine(rawLine: string): ParsedRecordLine | null {
  const stripped = rawLine.split("#")[0]?.trim() ?? "";
  if (!stripped) return null;
  const tokens = stripped.split(/\s+/);
  if (tokens.length < 2) return null;
  const recordName = tokens[0] ?? "";
  const segPart = recordName.split("/")[0] ?? "";
  if (!segPart) return null;

  const sigCount = Number.parseInt(tokens[1] ?? "", 10);
  if (!Number.isInteger(sigCount) || sigCount < 1 || sigCount > 512) return null;

  let samplingFrequencyHz = 250;
  let numSamples = 0;
  let baseTime = "";
  let baseDate = "";

  if (tokens[2]) {
    const fsRaw = tokens[2].split("/")[0]?.split("(")[0] ?? "";
    const fsNum = Number.parseFloat(fsRaw);
    if (!Number.isFinite(fsNum) || fsNum <= 0) return null;
    samplingFrequencyHz = fsNum;
  }
  if (tokens[3] !== undefined) {
    const samp = Number.parseInt(tokens[3], 10);
    if (!Number.isInteger(samp) || samp < 0) return null;
    numSamples = samp;
  }
  if (tokens[4]) baseTime = tokens[4];
  if (tokens[5]) baseDate = tokens[5];

  return {
    recordName,
    numSignals: sigCount,
    samplingFrequencyHz,
    numSamples,
    baseTime,
    baseDate,
    tokens,
  };
}

function isSignalLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return false;
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) return false;
  const fmt = parts[1] ?? "";
  return /^(?:8|16|24|32|61|80|160|212|310|311)(?:\+\d+)?$/.test(fmt);
}

/**
 * Checks whether a UTF-8 text payload is a PhysioNet / MIT-BIH WFDB `.hea` header file.
 */
export function isWfdbText(text: string): boolean {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  let parsedHeader: ParsedRecordLine | null = null;
  let signalLines = 0;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (!parsedHeader) {
      parsedHeader = parseRecordLine(trimmed);
      if (!parsedHeader) return false;
    } else if (isSignalLine(trimmed)) {
      signalLines++;
    } else {
      break;
    }
  }
  return parsedHeader !== null && signalLines >= parsedHeader.numSignals;
}

/**
 * Binary wrapper for `isWfdbText`.
 */
export function isWfdbBytes(bytes: Uint8Array): boolean {
  return isWfdbText(utf8Decoder.decode(bytes));
}

/**
 * Inspects a PhysioNet WFDB `.hea` header and summarizes sampling metadata, channels, dates, and comments.
 */
export function inspectWfdb(text: string): WfdbInspectResult {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  let parsed: ParsedRecordLine | null = null;
  const signals: string[] = [];
  const signalFiles: string[] = [];
  let commentLines = 0;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("#")) {
      commentLines++;
      continue;
    }
    if (!parsed) {
      parsed = parseRecordLine(trimmed);
      if (!parsed) {
        throw new Error("Invalid WFDB .hea record specification line");
      }
      continue;
    }
    if (isSignalLine(trimmed) && signals.length < parsed.numSignals) {
      const parts = trimmed.split(/\s+/);
      signalFiles.push(parts[0] ?? "");
      const desc = parts.length >= 9 ? parts.slice(8).join(" ") : (parts[0] ?? "signal");
      signals.push(desc);
    }
  }

  if (!parsed) {
    throw new Error("Empty or invalid WFDB .hea header");
  }

  return {
    recordName: parsed.recordName,
    numSignals: parsed.numSignals,
    samplingFrequencyHz: parsed.samplingFrequencyHz,
    numSamples: parsed.numSamples,
    baseTime: parsed.baseTime,
    baseDate: parsed.baseDate,
    signals,
    signalFiles,
    commentLines,
  };
}

/**
 * Scans a PhysioNet WFDB `.hea` header for base_date timestamps, PHI filenames, and clinical comments.
 */
export function scanWfdb(text: string, profile: DicomProfile = "basic"): WfdbScanResult {
  const header = inspectWfdb(text);
  const findings: WfdbPhiFinding[] = [];
  const lines = text.replace(/\r\n/g, "\n").split("\n");

  if (header.baseDate && !isSafeDate(header.baseDate)) {
    findings.push({
      region: "record",
      key: "base_date",
      severity: profile === "retain-dates-shifted" ? "medium" : "high",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "replaced",
      maskedValue: maskDicomValue(header.baseDate),
      detail: "WFDB record base_date calendar acquisition date",
    });
  }

  if (hasPhiInIdentifier(header.recordName)) {
    findings.push({
      region: "record",
      key: "record_name",
      severity: "high",
      action: "replaced",
      maskedValue: maskDicomValue(header.recordName),
      detail: "WFDB record name embeds subject or date identifier",
    });
  }

  for (const sigFile of header.signalFiles) {
    if (hasPhiInIdentifier(sigFile)) {
      findings.push({
        region: "signal",
        key: "signal_file",
        severity: "medium",
        action: "replaced",
        maskedValue: maskDicomValue(sigFile),
        detail: "WFDB signal filename embeds subject or date identifier",
      });
    }
  }

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("#")) continue;
    const keyMatch = trimmed.match(COMMENT_PHI_KEY_RE);
    if (keyMatch) {
      const key = (keyMatch[1] ?? "comment").trim();
      const val = (keyMatch[2] ?? "").trim();
      if (!isPlaceholderValue(val)) {
        const isAge = key.toLowerCase() === "age";
        const ageNum = isAge ? Number.parseInt(val, 10) : Number.NaN;
        if (isAge && Number.isFinite(ageNum) && ageNum <= 89) {
          continue;
        }
        findings.push({
          region: "comment",
          key,
          severity: isAge || /patient|name|dob|mrn/i.test(key) ? "critical" : "high",
          action: "scrubbed",
          maskedValue: maskDicomValue(val),
          detail: `WFDB clinical comment field '${key}'`,
        });
        continue;
      }
    }
    const { scrubbed } = scrubDicomNarrativeText(trimmed, scrubOpts(profile));
    if (scrubbed !== trimmed) {
      findings.push({
        region: "comment",
        key: "narrative",
        severity: "high",
        action: "scrubbed",
        maskedValue: maskDicomValue(trimmed.slice(1).trim()),
        detail: "Free-text PHI detected inside WFDB clinical comment",
      });
    }
  }

  const { score, grade } = computeScanScore(findings.map((f) => ({ severity: f.severity })));
  return {
    header,
    score,
    grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies a PhysioNet WFDB `.hea` header while preserving signal counts, frequencies, gains, and labels.
 */
export function deidentifyWfdb(
  text: string,
  options: WfdbDeidentifyOptions = {},
): WfdbDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-wfdb-secret";
  const anonymizeFilenames = options.anonymizeFilenames ?? false;
  const vault: UidVaultData = options.vault
    ? {
        ...options.vault,
        uidMap: { ...options.vault.uidMap },
        dateShifts: { ...options.vault.dateShifts },
      }
    : createEmptyVault(profile);

  const beforeScan = scanWfdb(text, profile);
  const shiftDays = deriveDicomShiftDays(secret, beforeScan.header.recordName || "wfdb");
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const outLines: string[] = [];

  let modifiedFields = 0;
  let seenRecordLine = false;
  let seenSignals = 0;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) {
      outLines.push(raw);
      continue;
    }

    if (trimmed.startsWith("#")) {
      const keyMatch = trimmed.match(COMMENT_PHI_KEY_RE);
      if (keyMatch) {
        const key = (keyMatch[1] ?? "").trim();
        const val = (keyMatch[2] ?? "").trim();
        if (!isPlaceholderValue(val)) {
          if (key.toLowerCase() === "age") {
            const ageNum = Number.parseInt(val, 10);
            if (Number.isFinite(ageNum) && ageNum > 89) {
              outLines.push(`# ${key}: 90+`);
              modifiedFields++;
            } else {
              outLines.push(raw);
            }
            continue;
          }
          if (/dob|birth|admission|discharge/i.test(key) && profile === "retain-dates-shifted") {
            const shifted = scrubDicomNarrativeText(val, scrubOpts(profile, shiftDays)).scrubbed;
            outLines.push(`# ${key}: ${shifted !== val ? shifted : "[REDACTED]"}`);
          } else {
            outLines.push(`# ${key}: [REDACTED]`);
          }
          modifiedFields++;
          continue;
        }
      }
      const { scrubbed } = scrubDicomNarrativeText(trimmed, scrubOpts(profile, shiftDays));
      if (scrubbed !== trimmed) {
        modifiedFields++;
      }
      outLines.push(scrubbed);
      continue;
    }

    if (!seenRecordLine) {
      const parsed = parseRecordLine(trimmed);
      seenRecordLine = true;
      if (parsed) {
        const tokens = [...parsed.tokens];
        if (anonymizeFilenames || hasPhiInIdentifier(parsed.recordName)) {
          tokens[0] = "sub-anon_wfdb";
          modifiedFields++;
        }
        if (parsed.baseDate && !isSafeDate(parsed.baseDate)) {
          tokens[5] = transformBaseDate(parsed.baseDate, profile, shiftDays, parsed.recordName);
          modifiedFields++;
        }
        outLines.push(tokens.join(" "));
        continue;
      }
    }

    if (isSignalLine(trimmed) && seenSignals < beforeScan.header.numSignals) {
      seenSignals++;
      const parts = trimmed.split(/\s+/);
      if (anonymizeFilenames || hasPhiInIdentifier(parts[0] ?? "")) {
        parts[0] = "sub-anon_wfdb.dat";
        modifiedFields++;
      }
      outLines.push(parts.join(" "));
      continue;
    }

    outLines.push(raw);
  }

  const outputText = outLines.join("\n");
  const afterScan = scanWfdb(outputText, profile);
  const finalizedVault = signUidVault(vault, secret);

  return {
    outputText,
    scoreBefore: beforeScan.score,
    scoreAfter: afterScan.score,
    gradeAfter: afterScan.grade,
    findingsCount: beforeScan.findings.length,
    modifiedFields,
    headerBefore: beforeScan.header,
    headerAfter: afterScan.header,
    signalCountPreserved:
      beforeScan.header.numSignals === afterScan.header.numSignals &&
      beforeScan.header.signals.join("|") === afterScan.header.signals.join("|"),
    samplingFrequencyPreserved:
      beforeScan.header.samplingFrequencyHz === afterScan.header.samplingFrequencyHz &&
      beforeScan.header.numSamples === afterScan.header.numSamples,
    vault: finalizedVault,
  };
}

/**
 * Generates a realistic synthetic PhysioNet WFDB `.hea` clinical ECG/ABP telemetry header.
 */
export function buildSampleWfdbText(): string {
  return [
    "pat_elena_20250412 4 360 650000 09:15:30 12/04/2025",
    "pat_elena_20250412.dat 212 200/mV 11 1024 995 -22131 0 MLII",
    "pat_elena_20250412.dat 212 200/mV 11 1024 1011 20052 0 V5",
    "pat_elena_20250412.dat 212 100/mmHg 11 1024 850 14209 0 ABP",
    "pat_elena_20250412.dat 212 1000/NU 11 1024 512 9811 0 PLETH",
    "# Patient: Elena Rostova",
    "# MRN: MRN-884210",
    "# DOB: 1931-05-14",
    "# Age: 94",
    "# Admission: 2025-04-10",
    "# Physician: Dr. Marcus Vance, St. Jude Cardiac ICU",
  ].join("\n");
}

export function buildSampleWfdbBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleWfdbText());
}
