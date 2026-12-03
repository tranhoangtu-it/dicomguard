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

export interface RdaInspectResult {
  format: "rda";
  nucleus: string;
  magneticFieldStrength: number;
  mrFrequency: number;
  tr: number;
  te: number;
  vectorSize: number;
  dwellTime: number;
  patientName: string;
  patientId: string;
  studyDate: string;
  headerByteLength: number;
  fidOffset: number;
  fidByteLength: number;
  fidSha256: string;
  keyValues: Record<string, string>;
}

export interface RdaPhiFinding {
  key: string;
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface RdaScanResult {
  header: RdaInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: RdaPhiFinding[];
}

export interface RdaDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface RdaDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  redactedKeys: number;
  fidPreserved: boolean;
  physicsPreserved: boolean;
  findings: RdaPhiFinding[];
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
  /^090Y$/,
  /^90\+$/,
];

const SAFE_PHYSICS_KEYS = new Set([
  "nucleus",
  "magneticfieldstrength",
  "mrfrequency",
  "tr",
  "te",
  "tm",
  "flipangle",
  "vectorSize".toLowerCase(),
  "dwelltime",
  "numberofrows",
  "numberofcolumns",
  "numberof3dparts",
  "pixelspacingrow",
  "pixelspacingcol",
  "pixelspacing3d",
  "voinumberofaverages",
  "csimatrixsize[0]",
  "csimatrixsize[1]",
  "csimatrixsize[2]",
  "patientsex",
  "softwareversion[0]",
  "transmitcoil",
  "acquisitionnumber",
]);

function isPlaceholderValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (/^\[(?:REDACTED(?:_[A-Z0-9_]+)?|UID_[^\]]+)\]$/.test(trimmed)) return true;
  if (/^2\.25\.\d+$/.test(trimmed)) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(trimmed));
}

function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? utf8Encoder.encode(input) : input;
}

function splitRdaHeaderAndFid(bytes: Uint8Array): {
  headerText: string;
  fidOffset: number;
  fidBytes: Uint8Array;
  newline: string;
} {
  const preview = utf8Decoder.decode(bytes.subarray(0, Math.min(bytes.byteLength, 32768)));
  const endMarker = ">>> End of header <<<";
  const markerPos = preview.indexOf(endMarker);
  if (markerPos < 0) {
    throw new Error("Invalid Siemens .rda header: missing '>>> End of header <<<'");
  }
  const afterMarkerPos = markerPos + endMarker.length;
  let lineEndOffset = afterMarkerPos;
  let newline = "\n";
  if (preview.startsWith("\r\n", afterMarkerPos)) {
    lineEndOffset += 2;
    newline = "\r\n";
  } else if (preview.startsWith("\n", afterMarkerPos)) {
    lineEndOffset += 1;
    newline = "\n";
  } else if (preview.includes("\r\n")) {
    newline = "\r\n";
  }
  const headerSliceText = preview.slice(0, lineEndOffset);
  const fidOffset = utf8Encoder.encode(headerSliceText).byteLength;
  return {
    headerText: preview.slice(0, afterMarkerPos),
    fidOffset,
    fidBytes: bytes.subarray(fidOffset),
    newline,
  };
}

/**
 * Returns true if UTF-8 header text resembles a Siemens `.rda` MRS spectroscopy file.
 */
export function isRdaText(text: string): boolean {
  const head = text.slice(0, 4096);
  return head.includes(">>> Begin of header <<<") && head.includes(">>> End of header <<<");
}

/**
 * Returns true if raw bytes resemble a Siemens `.rda` MRS spectroscopy file.
 */
export function isRdaBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 48) return false;
  return isRdaText(utf8Decoder.decode(bytes.subarray(0, Math.min(bytes.byteLength, 4096))));
}

interface ParsedRdaLine {
  raw: string;
  key: string;
  normKey: string;
  val: string;
}

function parseRdaLines(headerText: string): ParsedRdaLine[] {
  return headerText.split(/\r?\n/).map((raw) => {
    if (raw.startsWith(">>>")) {
      return { raw, key: "", normKey: "", val: "" };
    }
    const idx = raw.indexOf(":");
    if (idx <= 0) {
      return { raw, key: "", normKey: "", val: "" };
    }
    const key = raw.slice(0, idx).trim();
    const val = raw.slice(idx + 1).trim();
    return {
      raw,
      key,
      normKey: key.toLowerCase(),
      val,
    };
  });
}

function classifyRdaPhi(normKey: string, val: string, profile: DicomProfile): RdaPhiFinding | null {
  if (!normKey || SAFE_PHYSICS_KEYS.has(normKey) || isPlaceholderValue(val)) return null;

  if (normKey.endsWith("instanceuid") || normKey === "frameofreferenceuid") {
    return {
      key: normKey,
      severity: "high",
      action: "uid-remapped",
      maskedValue: "[UID_REDACTED]",
      detail: `Siemens .rda DICOM UID '${normKey}' exposes linkable study UID`,
    };
  }
  if (normKey === "patientname") {
    return {
      key: normKey,
      severity: "critical",
      action: "redacted",
      maskedValue: "ANONYMOUS",
      detail: "Siemens .rda PatientName contains direct patient identity",
    };
  }
  if (normKey === "patientid") {
    return {
      key: normKey,
      severity: "critical",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: "Siemens .rda PatientID contains direct MRN",
    };
  }
  if (normKey === "patientbirthdate") {
    return {
      key: normKey,
      severity: "critical",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: "19000101",
      detail: "Siemens .rda PatientBirthDate exposes patient DOB",
    };
  }
  if (normKey === "patientage") {
    const ageMatch = val.match(/^0*(\d{1,3})[Yy]$/);
    if (ageMatch && Number(ageMatch[1]) > 89) {
      return {
        key: normKey,
        severity: "high",
        action: "redacted",
        maskedValue: "090Y",
        detail: "Siemens .rda PatientAge > 89 exceeds HIPAA Safe Harbor limit",
      };
    }
    return null;
  }
  if (/^(?:studydate|seriesdate|acquisitiondate|contentdate)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "high",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: "19000101",
      detail: `Siemens .rda clinical date '${normKey}' exposes scan date`,
    };
  }
  if (/^(?:referringphysicianname|operatorsname|performingphysicianname)$/.test(normKey)) {
    return {
      key: normKey,
      severity: "medium",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Siemens .rda clinician '${normKey}' exposes staff identity`,
    };
  }
  if (/^(?:institutionname|institutionaddress|stationname)$/.test(normKey)) {
    if (profile === "retain-device" && normKey === "stationname") return null;
    return {
      key: normKey,
      severity: "medium",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Siemens .rda site/device '${normKey}' exposes facility metadata`,
    };
  }
  if (
    /^(?:studydescription|seriesdescription|performedprocedurestepdescription|patientcomments)$/.test(
      normKey,
    )
  ) {
    return {
      key: normKey,
      severity: "high",
      action: "redacted",
      maskedValue: "[REDACTED]",
      detail: `Siemens .rda narrative '${normKey}' may contain clinical/patient PHI`,
    };
  }
  return null;
}

/**
 * Inspects a Siemens `.rda` MR spectroscopy header + IEEE-754 float64 FID binary payload.
 */
export function inspectRda(input: Uint8Array | string): RdaInspectResult {
  const bytes = toBytes(input);
  if (!isRdaBytes(bytes)) {
    throw new Error("Invalid Siemens .rda header: missing Begin/End header markers");
  }
  const { headerText, fidOffset, fidBytes } = splitRdaHeaderAndFid(bytes);
  const parsed = parseRdaLines(headerText);
  const keyValues: Record<string, string> = {};
  for (const row of parsed) {
    if (row.normKey) keyValues[row.normKey] = row.val;
  }

  return {
    format: "rda",
    nucleus: keyValues.nucleus ?? "",
    magneticFieldStrength: Number(keyValues.magneticfieldstrength ?? 0) || 0,
    mrFrequency: Number(keyValues.mrfrequency ?? 0) || 0,
    tr: Number(keyValues.tr ?? 0) || 0,
    te: Number(keyValues.te ?? 0) || 0,
    vectorSize: Number(keyValues.vectorsize ?? 0) || 0,
    dwellTime: Number(keyValues.dwelltime ?? 0) || 0,
    patientName: keyValues.patientname ?? "",
    patientId: keyValues.patientid ?? "",
    studyDate: keyValues.studydate ?? "",
    headerByteLength: utf8Encoder.encode(headerText).byteLength,
    fidOffset,
    fidByteLength: fidBytes.byteLength,
    fidSha256: sha256HexBytes(fidBytes),
    keyValues,
  };
}

/**
 * Scans a Siemens `.rda` MRS file for patient identity, >89 age, UIDs, dates, clinician & narrative PHI.
 */
export function scanRda(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): RdaScanResult {
  const bytes = toBytes(input);
  const header = inspectRda(bytes);
  const { headerText } = splitRdaHeaderAndFid(bytes);
  const parsed = parseRdaLines(headerText);
  const findings: RdaPhiFinding[] = [];

  for (const row of parsed) {
    if (!row.normKey) continue;
    const f = classifyRdaPhi(row.normKey, row.val, profile);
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
 * De-identifies Siemens `.rda` MRS headers while preserving spectroscopy physics (`Nucleus`,
 * `MagneticFieldStrength`, `MRFrequency`, `TR`, `TE`, `VectorSize`, `DwellTime`) and binary FID points bit-for-bit.
 */
export function deidentifyRda(
  input: Uint8Array | string,
  options: RdaDeidentifyOptions = {},
): RdaDeidentifyResult {
  const origBytes = toBytes(input);
  const profile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-rda-key";
  const vault: UidVaultData = options.vault
    ? { ...options.vault, uidMap: { ...options.vault.uidMap } }
    : createEmptyVault(profile);

  const before = scanRda(origBytes, profile);
  const { headerText, fidBytes, newline } = splitRdaHeaderAndFid(origBytes);
  const parsed = parseRdaLines(headerText);

  const subjectKey = before.header.patientId || before.header.patientName || "default-rda";
  const shiftDays = deriveDicomShiftDays(subjectKey, secret);

  let remappedUids = 0;
  let redactedKeys = 0;

  const outLines = parsed.map((row) => {
    if (!row.normKey) return row.raw;
    const f = classifyRdaPhi(row.normKey, row.val, profile);
    if (!f) return row.raw;

    let replacement = f.maskedValue;
    if (f.action === "uid-remapped") {
      const uid = vault.uidMap[row.val] ?? deriveDicomUid(row.val, secret);
      vault.uidMap[row.val] = uid;
      remappedUids += 1;
      replacement = uid;
    } else if (f.action === "date-shifted") {
      const isBirth = row.normKey === "patientbirthdate";
      replacement =
        profile === "retain-dates-shifted" && !isBirth
          ? shiftDicomDate(row.val, shiftDays)
          : "19000101";
      redactedKeys += 1;
    } else {
      redactedKeys += 1;
    }

    return `${row.key}: ${replacement}`;
  });

  const rebuiltHeaderText = `${outLines.join(newline)}${newline}`;
  const cleanHeaderBytes = utf8Encoder.encode(rebuiltHeaderText);
  const outputBytes = new Uint8Array(cleanHeaderBytes.byteLength + fidBytes.byteLength);
  outputBytes.set(cleanHeaderBytes, 0);
  outputBytes.set(fidBytes, cleanHeaderBytes.byteLength);

  const after = scanRda(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const fidPreserved = before.header.fidSha256 === after.header.fidSha256;
  const physicsPreserved =
    before.header.nucleus === after.header.nucleus &&
    before.header.magneticFieldStrength === after.header.magneticFieldStrength &&
    before.header.tr === after.header.tr &&
    before.header.te === after.header.te &&
    before.header.vectorSize === after.header.vectorSize &&
    before.header.dwellTime === after.header.dwellTime;

  return {
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    redactedKeys,
    fidPreserved,
    physicsPreserved,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleRdaText(): string {
  const lines = [
    ">>> Begin of header <<<",
    "PatientName: Vance^Elena",
    "PatientID: RDA-MRN-193402",
    "PatientBirthDate: 19340512",
    "PatientSex: F",
    "PatientAge: 091Y",
    "StudyDate: 20250314",
    "SeriesDate: 20250314",
    "StudyInstanceUID: 1.3.12.2.1107.5.2.43.167048.20250314093000",
    "SeriesInstanceUID: 1.3.12.2.1107.5.2.43.167048.20250314093500",
    "ReferringPhysicianName: Dr. Marcus Bell",
    "InstitutionName: Nordic Spectroscopy Center",
    "StationName: PRISMA_3T_MAIN",
    "StudyDescription: Hippocampus SVS MRS for Elena Vance",
    "Nucleus: 1H",
    "MagneticFieldStrength: 2.893620",
    "MRFrequency: 123.258741",
    "TR: 2000.000000",
    "TE: 30.000000",
    "TM: 10.000000",
    "VectorSize: 2048",
    "DwellTime: 500",
    "NumberOfRows: 1",
    "NumberOfColumns: 1",
    "NumberOf3DParts: 1",
    "PixelSpacingRow: 20.000000",
    "PixelSpacingCol: 20.000000",
    "PixelSpacing3D: 20.000000",
    ">>> End of header <<<",
  ];
  return `${lines.join("\n")}\n`;
}

export function buildSampleRdaBytes(): Uint8Array {
  const headerBytes = utf8Encoder.encode(buildSampleRdaText());
  const fid = new Uint8Array(32);
  for (let i = 0; i < fid.length; i++) {
    fid[i] = (i * 23 + 11) & 0xff;
  }
  const combined = new Uint8Array(headerBytes.byteLength + fid.byteLength);
  combined.set(headerBytes, 0);
  combined.set(fid, headerBytes.byteLength);
  return combined;
}
