import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  sha256HexBytes,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface FdfInspectResult {
  format: "fdf";
  rank: number;
  spatialRank: string;
  matrix: number[];
  roi: number[];
  storage: string;
  bits: number;
  bigendian: number;
  patientName: string;
  patientId: string;
  studyId: string;
  studyDate: string;
  headerByteLength: number;
  voxelOffset: number;
  voxelByteLength: number;
  voxelSha256: string;
  keyValues: Record<string, string>;
}

export interface FdfPhiFinding {
  key: string;
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface FdfScanResult {
  header: FdfInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: FdfPhiFinding[];
}

export interface FdfDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface FdfDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  redactedKeys: number;
  voxelsPreserved: boolean;
  geometryPreserved: boolean;
  findings: FdfPhiFinding[];
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const SAFE_PLACEHOLDERS = [
  /^\[redacted\]$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^unknown$/i,
  /^19000101$/,
  /^1900-01-01$/,
];

const SAFE_PHYSICS_KEYS = new Set([
  "rank",
  "spatial_rank",
  "storage",
  "bits",
  "type",
  "matrix",
  "abscissa",
  "ordinate",
  "span",
  "origin",
  "nucleus",
  "nucfreq",
  "location",
  "roi",
  "orientation",
  "gap",
  "array_index",
  "array_dim",
  "display_order",
  "te",
  "tr",
  "ti",
  "flip",
  "slices",
  "slice_no",
  "echoes",
  "echo_no",
  "bigendian",
  "checksum",
  "pss",
  "psi",
  "phi",
  "theta",
]);

function isPlaceholderValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (/^\[(?:REDACTED(?:_[A-Z0-9_]+)?|UID_[^\]]+)\]$/.test(trimmed)) return true;
  if (/^(?:2\.25\.\d+|STUDY-\d{6,})$/.test(trimmed)) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(trimmed));
}

function unquoteCString(raw: string): { quoted: boolean; inner: string } {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return { quoted: true, inner: trimmed.slice(1, -1) };
  }
  return { quoted: false, inner: trimmed };
}

function splitHeaderAndPayload(bytes: Uint8Array): {
  headerText: string;
  hasNullSep: boolean;
  voxelBytes: Uint8Array;
  voxelOffset: number;
} {
  const nullIdx = bytes.indexOf(0x00);
  if (nullIdx >= 0) {
    return {
      headerText: utf8Decoder.decode(bytes.subarray(0, nullIdx)),
      hasNullSep: true,
      voxelBytes: bytes.subarray(nullIdx + 1),
      voxelOffset: nullIdx + 1,
    };
  }
  return {
    headerText: utf8Decoder.decode(bytes),
    hasNullSep: false,
    voxelBytes: new Uint8Array(0),
    voxelOffset: bytes.byteLength,
  };
}

function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? utf8Encoder.encode(input) : input;
}

/**
 * Returns true if the UTF-8 header text resembles a Varian/Agilent `.fdf` MRI file.
 */
export function isFdfText(text: string): boolean {
  const head = text.slice(0, 4096);
  if (head.includes("#!/usr/local/fdf/startup")) return true;
  const hasRank = /\bfloat\s+rank\s*=\s*\d+/i.test(head);
  const hasMatrixOrStorage =
    /\b(?:float|int|char)\s+\*?spatial_rank\s*=/i.test(head) ||
    /\bfloat\s+matrix\[\]\s*=\s*\{/i.test(head) ||
    /\bchar\s+\*?storage\s*=/i.test(head);
  return hasRank && hasMatrixOrStorage;
}

/**
 * Returns true if raw bytes resemble a Varian/Agilent `.fdf` binary file.
 */
export function isFdfBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 32) return false;
  const nullIdx = bytes.indexOf(0x00);
  const headSlice = bytes.subarray(
    0,
    nullIdx >= 0 ? Math.min(nullIdx, 4096) : Math.min(bytes.byteLength, 4096),
  );
  return isFdfText(utf8Decoder.decode(headSlice));
}

interface ParsedFdfLine {
  rawLine: string;
  normKey: string;
  prefix: string;
  rawVal: string;
  unquotedVal: string;
  quoted: boolean;
  suffix: string;
}

function parseFdfLines(headerText: string): ParsedFdfLine[] {
  const lines = headerText.split(/\r?\n/);
  return lines.map((rawLine) => {
    const stmtMatch = rawLine.match(
      /^(\s*(?:char|int|float)\s+\*?([A-Za-z0-9_]+)(?:\[\])?\s*=\s*)(.*?)(;\s*)$/,
    );
    if (!stmtMatch) {
      return {
        rawLine,
        normKey: "",
        prefix: "",
        rawVal: "",
        unquotedVal: "",
        quoted: false,
        suffix: "",
      };
    }
    const prefix = stmtMatch[1] ?? "";
    const rawKey = stmtMatch[2] ?? "";
    const rawVal = stmtMatch[3] ?? "";
    const suffix = stmtMatch[4] ?? ";";
    const { quoted, inner } = unquoteCString(rawVal);
    return {
      rawLine,
      normKey: rawKey.trim().toLowerCase(),
      prefix,
      rawVal,
      unquotedVal: inner,
      quoted,
      suffix,
    };
  });
}

function parseBraceNumbers(rawVal: string): number[] {
  const match = rawVal.match(/\{([^}]+)\}/);
  if (!match?.[1]) return [];
  return match[1]
    .split(",")
    .map((p) => Number(p.trim()))
    .filter((n) => Number.isFinite(n));
}

function classifyFdfPhi(normKey: string, val: string, profile: DicomProfile): FdfPhiFinding | null {
  if (!normKey || SAFE_PHYSICS_KEYS.has(normKey) || isPlaceholderValue(val)) return null;

  if (
    normKey === "studyid" ||
    normKey === "study_id" ||
    normKey === "studyinstanceuid" ||
    normKey === "seriesinstanceuid" ||
    normKey === "sopinstanceuid" ||
    normKey === "frameofreferenceuid"
  ) {
    return {
      key: normKey,
      severity: "high",
      action: "uid-remapped",
      maskedValue: "[UID_REDACTED]",
      detail: `Varian FDF study/UID field '${normKey}' exposes linkable study identifier`,
    };
  }
  if (/^(?:patient_?name|name|subject_?name|subject)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "critical",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Varian FDF subject name '${normKey}' contains direct PHI`,
    };
  }
  if (/^(?:patient_?id|subject_?id|mrn)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "critical",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Varian FDF patient/subject ID '${normKey}' contains direct identifier`,
    };
  }
  if (/^(?:dob|birth_?date|birthdate|patient_?birth_?date)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "critical",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: "19000101",
      detail: `Varian FDF birth date '${normKey}' exposes patient DOB`,
    };
  }
  if (/^(?:date|study_?date|acquisition_?date|acqdate|scan_?date)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "high",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: "19000101",
      detail: `Varian FDF acquisition/study date '${normKey}' exposes clinical date`,
    };
  }
  if (
    /^(?:operator|technician|physician|referring_?physician|investigator|pi|user)$/.test(normKey)
  ) {
    return {
      key: normKey,
      severity: "medium",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Varian FDF staff/operator '${normKey}' exposes personnel name`,
    };
  }
  if (
    /^(?:site|institution|hospital|facility|location_?name|address|console|host)$/.test(normKey)
  ) {
    if (profile === "retain-device" && /^(?:site|institution|console)$/.test(normKey)) {
      return null;
    }
    return {
      key: normKey,
      severity: "medium",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Varian FDF facility/site '${normKey}' exposes institution metadata`,
    };
  }
  if (/^(?:comment|comments|note|notes|description|study_?description)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "high",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Varian FDF free-text '${normKey}' may contain patient/clinical PHI`,
    };
  }
  return null;
}

function shiftFdfDate(rawVal: string, shiftDays: number, isBirth: boolean): string {
  const iso = rawVal.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (iso) {
    if (isBirth) return "1900-01-01";
    const shifted = shiftDicomDate(`${iso[1]}${iso[2]}${iso[3]}`, shiftDays);
    return `${shifted.slice(0, 4)}-${shifted.slice(4, 6)}-${shifted.slice(6, 8)}`;
  }
  const compact = rawVal.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (compact) {
    return isBirth ? "19000101" : shiftDicomDate(rawVal, shiftDays);
  }
  return "19000101";
}

/**
 * Inspects a Varian/Agilent `.fdf` MRI file (ASCII C-style header + trailing binary pixel payload).
 */
export function inspectFdf(input: Uint8Array | string): FdfInspectResult {
  const bytes = toBytes(input);
  if (!isFdfBytes(bytes)) {
    throw new Error("Invalid Varian FDF header: missing startup or rank/matrix fields");
  }
  const { headerText, voxelBytes, voxelOffset } = splitHeaderAndPayload(bytes);
  const parsed = parseFdfLines(headerText);
  const keyValues: Record<string, string> = {};
  for (const row of parsed) {
    if (row.normKey) {
      keyValues[row.normKey] = row.unquotedVal;
    }
  }
  const rank = Number(keyValues.rank ?? 0) || 0;
  const matrix = parseBraceNumbers(keyValues.matrix ?? "");
  const roi = parseBraceNumbers(keyValues.roi ?? "");
  const bits = Number(keyValues.bits ?? 0) || 0;
  const bigendian = Number(keyValues.bigendian ?? 0) || 0;

  return {
    format: "fdf",
    rank,
    spatialRank: keyValues.spatial_rank ?? "",
    matrix,
    roi,
    storage: keyValues.storage ?? "",
    bits,
    bigendian,
    patientName: keyValues.patient_name ?? keyValues.patientname ?? keyValues.name ?? "",
    patientId: keyValues.patient_id ?? keyValues.patientid ?? keyValues.subject_id ?? "",
    studyId: keyValues.studyid ?? keyValues.study_id ?? "",
    studyDate: keyValues.date ?? keyValues.study_date ?? keyValues.acqdate ?? "",
    headerByteLength: utf8Encoder.encode(headerText).byteLength,
    voxelOffset,
    voxelByteLength: voxelBytes.byteLength,
    voxelSha256: sha256HexBytes(voxelBytes),
    keyValues,
  };
}

/**
 * Scans a Varian/Agilent `.fdf` MRI file for patient, operator, study, date & facility PHI.
 */
export function scanFdf(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): FdfScanResult {
  const bytes = toBytes(input);
  const header = inspectFdf(bytes);
  const { headerText } = splitHeaderAndPayload(bytes);
  const parsed = parseFdfLines(headerText);
  const findings: FdfPhiFinding[] = [];
  for (const row of parsed) {
    if (!row.normKey) continue;
    const f = classifyFdfPhi(row.normKey, row.unquotedVal, profile);
    if (f) findings.push(f);
  }
  const { score, grade } = computeScanScore(findings);
  return {
    header,
    score,
    grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies Varian/Agilent `.fdf` ASCII headers while byte-identically preserving the `\0`
 * separator and raw binary MRI pixel payload (`voxelSha256`).
 */
export function deidentifyFdf(
  input: Uint8Array | string,
  options: FdfDeidentifyOptions = {},
): FdfDeidentifyResult {
  const origBytes = toBytes(input);
  const profile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-fdf-key";
  const vault: UidVaultData = options.vault
    ? { ...options.vault, uidMap: { ...options.vault.uidMap } }
    : createEmptyVault(profile);

  const before = scanFdf(origBytes, profile);
  const { headerText, hasNullSep, voxelBytes } = splitHeaderAndPayload(origBytes);
  const parsed = parseFdfLines(headerText);
  const newline = headerText.includes("\r\n") ? "\r\n" : "\n";

  const subjectKey =
    before.header.patientId || before.header.patientName || before.header.studyId || "default-fdf";
  const shiftDays = deriveDicomShiftDays(subjectKey, secret);

  let remappedUids = 0;
  let redactedKeys = 0;

  const outLines = parsed.map((row) => {
    if (!row.normKey) return row.rawLine;
    const finding = classifyFdfPhi(row.normKey, row.unquotedVal, profile);
    if (!finding) return row.rawLine;

    let replacement = finding.maskedValue;
    if (finding.action === "uid-remapped") {
      const uid = vault.uidMap[row.unquotedVal] ?? deriveDicomUid(row.unquotedVal, secret);
      vault.uidMap[row.unquotedVal] = uid;
      remappedUids += 1;
      replacement = row.normKey === "studyid" ? `STUDY-${uid.slice(-8)}` : uid;
    } else if (finding.action === "date-shifted" || /date|dob|birth/.test(row.normKey)) {
      const isBirth = /dob|birth/.test(row.normKey);
      replacement =
        profile === "retain-dates-shifted"
          ? shiftFdfDate(row.unquotedVal, shiftDays, isBirth)
          : isBirth || row.unquotedVal.includes("-")
            ? "1900-01-01"
            : "19000101";
      redactedKeys += 1;
    } else {
      replacement = /^(?:patient_?name|name|subject_?name|subject)$/.test(row.normKey)
        ? "ANONYMOUS"
        : "[REDACTED]";
      redactedKeys += 1;
    }

    const formatted = row.quoted ? `"${replacement}"` : replacement;
    return `${row.prefix}${formatted}${row.suffix}`;
  });

  const cleanHeaderText = outLines.join(newline);
  const cleanHeaderBytes = utf8Encoder.encode(cleanHeaderText);
  const sepLen = hasNullSep ? 1 : 0;
  const outputBytes = new Uint8Array(cleanHeaderBytes.byteLength + sepLen + voxelBytes.byteLength);
  outputBytes.set(cleanHeaderBytes, 0);
  if (hasNullSep) {
    outputBytes[cleanHeaderBytes.byteLength] = 0x00;
  }
  outputBytes.set(voxelBytes, cleanHeaderBytes.byteLength + sepLen);

  const after = scanFdf(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const voxelsPreserved = before.header.voxelSha256 === after.header.voxelSha256;
  const geometryPreserved =
    before.header.rank === after.header.rank &&
    before.header.spatialRank === after.header.spatialRank &&
    JSON.stringify(before.header.matrix) === JSON.stringify(after.header.matrix) &&
    JSON.stringify(before.header.roi) === JSON.stringify(after.header.roi) &&
    before.header.storage === after.header.storage &&
    before.header.bits === after.header.bits;

  return {
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    redactedKeys,
    voxelsPreserved,
    geometryPreserved,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleFdfText(): string {
  const lines = [
    "#!/usr/local/fdf/startup",
    "float  rank = 2;",
    'char  *spatial_rank = "2dfov";',
    'char  *storage = "float";',
    "float  bits = 32;",
    'char  *type = "absval";',
    "float  matrix[] = {2, 2};",
    "float  roi[] = {24.000000, 24.000000, 0.500000};",
    "float  TE = 12.5;",
    "float  TR = 500.0;",
    "int    bigendian = 0;",
    'char  *studyid = "ONCO-STUDY-2025-884";',
    'char  *patient_name = "Vance, Elena";',
    'char  *patient_id = "FDF-MRN-193402";',
    'char  *dob = "1934-05-12";',
    'char  *date = "2025-03-14";',
    'char  *operator = "Dr. Marcus Bell";',
    'char  *site = "Nordic Translational MRI Center";',
    'char  *notes = "Pre-op axial scout for Elena Vance";',
    "int    checksum = 0;",
  ];
  return `${lines.join("\n")}\n`;
}

export function buildSampleFdfBytes(): Uint8Array {
  const headerBytes = utf8Encoder.encode(buildSampleFdfText());
  const voxels = new Uint8Array(16);
  for (let i = 0; i < voxels.length; i++) {
    voxels[i] = (i * 19 + 5) & 0xff;
  }
  const combined = new Uint8Array(headerBytes.byteLength + 1 + voxels.byteLength);
  combined.set(headerBytes, 0);
  combined[headerBytes.byteLength] = 0x00;
  combined.set(voxels, headerBytes.byteLength + 1);
  return combined;
}
