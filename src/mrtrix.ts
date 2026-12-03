import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  sha256HexBytes,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface MrtrixInspectResult {
  format: "mrtrix";
  dimensions: number[];
  voxelSizes: number[];
  layout: string;
  datatype: string;
  patientName: string;
  patientId: string;
  studyDate: string;
  dwSchemeRows: number;
  commandHistoryCount: number;
  commentCount: number;
  headerByteLength: number;
  voxelOffset: number;
  voxelByteLength: number;
  voxelSha256: string;
  keyValues: Record<string, string>;
}

export interface MrtrixPhiFinding {
  kind: "command-history" | "comment" | "key-value";
  key: string;
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface MrtrixScanResult {
  header: MrtrixInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: MrtrixPhiFinding[];
}

export interface MrtrixDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface MrtrixDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  redactedKeys: number;
  voxelsPreserved: boolean;
  geometryPreserved: boolean;
  dataOffsetValid: boolean;
  findings: MrtrixPhiFinding[];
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
];

const SAFE_PHYSICS_KEYS = new Set([
  "dim",
  "vox",
  "layout",
  "datatype",
  "file",
  "transform",
  "dw_scheme",
  "pe_scheme",
  "phaseencodingdirection",
  "totalreadouttime",
  "echotime",
  "repetitiontime",
  "flipangle",
  "multibandaccelerationfactor",
  "mrtrix_version",
  "scaling",
  "dicomguard_patient_identity_removed",
]);

function decodeInputBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? utf8Encoder.encode(input) : input;
}

function isSafePlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(trimmed)) return true;
  if (/^2\.25\.\d+$/.test(trimmed)) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(trimmed));
}

function findHeaderEnd(bytes: Uint8Array): { headerText: string; headerByteEnd: number } | null {
  const limit = Math.min(bytes.byteLength, 262_144);
  const headStr = utf8Decoder.decode(bytes.subarray(0, limit));
  if (!headStr.startsWith("mrtrix image\n") && !headStr.startsWith("mrtrix image\r\n")) {
    return null;
  }
  const endMatch = headStr.match(/(?:^|\r?\n)END(?:\r?\n|$)/);
  if (!endMatch || endMatch.index === undefined) {
    return null;
  }
  const endStrPos = endMatch.index + endMatch[0].length;
  const headerSlice = headStr.slice(0, endStrPos);
  const headerByteEnd = utf8Encoder.encode(headerSlice).byteLength;
  return { headerText: headerSlice, headerByteEnd };
}

export function isMrtrixText(text: string): boolean {
  const head = text.slice(0, 4096);
  return (
    (head.startsWith("mrtrix image\n") || head.startsWith("mrtrix image\r\n")) &&
    /(?:^|\r?\n)END(?:\r?\n|$)/.test(head)
  );
}

export function isMrtrixBytes(bytes: Uint8Array): boolean {
  return findHeaderEnd(bytes) !== null;
}

function parseHeaderLines(headerText: string): Array<{
  raw: string;
  key?: string;
  normKey?: string;
  value?: string;
  isEnd: boolean;
}> {
  const rawLines = headerText.split(/\r?\n/);
  // Remove trailing empty entry produced by trailing newline after END
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }
  return rawLines.map((raw) => {
    const trimmed = raw.trim();
    if (trimmed === "END") {
      return { raw, isEnd: true };
    }
    const colonIdx = raw.indexOf(":");
    if (colonIdx > 0 && trimmed !== "mrtrix image") {
      const key = raw.slice(0, colonIdx).trim();
      const value = raw.slice(colonIdx + 1).trim();
      return { raw, key, normKey: key.toLowerCase(), value, isEnd: false };
    }
    return { raw, isEnd: false };
  });
}

function classifyMrtrixPhi(
  rawKey: string,
  normKey: string,
  value: string,
  profile: DicomProfile,
  alreadyDeidentified: boolean,
): MrtrixPhiFinding | null {
  if (!value || isSafePlaceholder(value)) return null;
  if (SAFE_PHYSICS_KEYS.has(normKey)) return null;

  if (
    normKey.includes("studyinstanceuid") ||
    normKey.includes("seriesinstanceuid") ||
    normKey.includes("sopinstanceuid") ||
    normKey === "study_uid" ||
    normKey === "series_uid"
  ) {
    return {
      kind: "key-value",
      key: rawKey,
      severity: "medium",
      action: "uid-remapped",
      maskedValue: maskDicomValue(value),
      detail: `MRtrix header UID (${rawKey}) requires deterministic 2.25.* remapping`,
    };
  }

  if (
    normKey.includes("birthdate") ||
    normKey.includes("birth_date") ||
    normKey.includes("studydate") ||
    normKey.includes("study_date") ||
    normKey.includes("acq_date") ||
    normKey === "date"
  ) {
    if (profile === "retain-dates-shifted" && alreadyDeidentified) {
      return null;
    }
    return {
      kind: "key-value",
      key: rawKey,
      severity: normKey.includes("birth") ? "critical" : "medium",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: maskDicomValue(value),
      detail: `MRtrix date field (${rawKey}) contains temporal PHI`,
    };
  }

  if (normKey === "command_history") {
    return {
      kind: "command-history",
      key: rawKey,
      severity: "medium",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: "MRtrix command_history may embed local operator paths or patient directory names",
    };
  }

  if (normKey === "comments" || normKey === "comment") {
    return {
      kind: "comment",
      key: rawKey,
      severity: "high",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: "MRtrix header comments may contain patient names or clinical identifiers",
    };
  }

  if (normKey.includes("institution") || normKey.includes("station")) {
    if (profile === "retain-device") return null;
    return {
      kind: "key-value",
      key: rawKey,
      severity: "low",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: `MRtrix site metadata (${rawKey}) identifies scanning facility`,
    };
  }

  if (
    normKey.includes("patient") ||
    normKey.includes("physician") ||
    normKey.includes("operator") ||
    normKey.includes("referring") ||
    normKey.includes("performing") ||
    normKey.includes("study_description") ||
    normKey.includes("studydescription") ||
    normKey.includes("seriesdescription")
  ) {
    return {
      kind: "key-value",
      key: rawKey,
      severity: normKey.includes("patient") ? "critical" : "high",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: `MRtrix clinical header field (${rawKey}) contains direct or indirect PHI`,
    };
  }

  return null;
}

function shiftMrtrixDate(rawVal: string, shiftDays: number, isBirthDate: boolean): string {
  const m = rawVal.trim().match(/^(\d{4})([./-]?)(\d{2})\2(\d{2})(.*)$/);
  if (!m) return "[REDACTED]";
  const year = Number.parseInt(m[1] ?? "0", 10);
  const sep = m[2] ?? "";
  if (isBirthDate && year > 0 && new Date().getUTCFullYear() - year > 89) {
    return sep ? `1900${sep}01${sep}01` : "19000101";
  }
  const shifted = shiftDicomDate(`${m[1]}${m[3]}${m[4]}`, shiftDays);
  const formatted = sep
    ? `${shifted.slice(0, 4)}${sep}${shifted.slice(4, 6)}${sep}${shifted.slice(6, 8)}`
    : shifted;
  return `${formatted}${m[5] ?? ""}`;
}

export function inspectMrtrix(input: Uint8Array | string): MrtrixInspectResult {
  const bytes = decodeInputBytes(input);
  const found = findHeaderEnd(bytes);
  if (!found) {
    throw new Error("Invalid MRtrix .mif header: missing 'mrtrix image' or 'END' marker");
  }
  const parsed = parseHeaderLines(found.headerText);
  const keyValues: Record<string, string> = {};
  let dwSchemeRows = 0;
  let commandHistoryCount = 0;
  let commentCount = 0;
  let fileOffset = found.headerByteEnd;

  for (const item of parsed) {
    if (!item.key || !item.normKey || item.value === undefined) continue;
    if (item.normKey === "dw_scheme") {
      dwSchemeRows++;
    } else if (item.normKey === "command_history") {
      commandHistoryCount++;
    } else if (item.normKey === "comments" || item.normKey === "comment") {
      commentCount++;
    } else if (item.normKey === "file") {
      const m = item.value.match(/^\.\s+(\d+)$/);
      if (m?.[1]) {
        const off = Number.parseInt(m[1], 10);
        if (Number.isFinite(off) && off >= found.headerByteEnd && off <= bytes.byteLength) {
          fileOffset = off;
        }
      }
    }
    keyValues[item.normKey] = item.value;
  }

  const dimensions = (keyValues.dim ?? "")
    .split(",")
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n));
  const voxelSizes = (keyValues.vox ?? "")
    .split(",")
    .map((s) => Number.parseFloat(s.trim()))
    .filter((n) => Number.isFinite(n));
  const voxelBytes = bytes.subarray(fileOffset);

  return {
    format: "mrtrix",
    dimensions,
    voxelSizes,
    layout: keyValues.layout ?? "",
    datatype: keyValues.datatype ?? "",
    patientName: keyValues.patientname ?? keyValues.patient_name ?? "",
    patientId: keyValues.patientid ?? keyValues.patient_id ?? "",
    studyDate: keyValues.studydate ?? keyValues.study_date ?? "",
    dwSchemeRows,
    commandHistoryCount,
    commentCount,
    headerByteLength: found.headerByteEnd,
    voxelOffset: fileOffset,
    voxelByteLength: voxelBytes.byteLength,
    voxelSha256: sha256HexBytes(voxelBytes),
    keyValues,
  };
}

export function scanMrtrix(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): MrtrixScanResult {
  const bytes = decodeInputBytes(input);
  const header = inspectMrtrix(bytes);
  const found = findHeaderEnd(bytes);
  if (!found) {
    throw new Error("Invalid MRtrix .mif header");
  }
  const parsed = parseHeaderLines(found.headerText);
  const alreadyDeidentified =
    (header.keyValues.dicomguard_patient_identity_removed ?? "").toUpperCase() === "YES";
  const findings: MrtrixPhiFinding[] = [];

  for (const item of parsed) {
    if (!item.key || !item.normKey || item.value === undefined) continue;
    const f = classifyMrtrixPhi(item.key, item.normKey, item.value, profile, alreadyDeidentified);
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

export function deidentifyMrtrix(
  input: Uint8Array | string,
  options: MrtrixDeidentifyOptions = {},
): MrtrixDeidentifyResult {
  const origBytes = decodeInputBytes(input);
  const found = findHeaderEnd(origBytes);
  if (!found) {
    throw new Error("Invalid MRtrix .mif header: missing 'mrtrix image' or 'END' marker");
  }

  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-mrtrix-key";
  const vault: UidVaultData = options.vault ? { ...options.vault } : createEmptyVault(profile);

  const before = scanMrtrix(origBytes, profile);
  const voxelBytes = origBytes.subarray(before.header.voxelOffset);
  const newline = found.headerText.includes("\r\n") ? "\r\n" : "\n";
  const parsed = parseHeaderLines(found.headerText);
  const alreadyDeidentified =
    (before.header.keyValues.dicomguard_patient_identity_removed ?? "").toUpperCase() === "YES";

  const subjectKey = before.header.patientId || before.header.patientName || "default-mrtrix";
  const shiftDays = vault.dateShifts[subjectKey] ?? deriveDicomShiftDays(subjectKey, secret);
  vault.dateShifts[subjectKey] = shiftDays;

  let remappedUids = 0;
  let redactedKeys = 0;
  let fileLineIdx = -1;
  let hasIdentityMarker = alreadyDeidentified;
  const outLines: string[] = [];

  for (const item of parsed) {
    if (item.isEnd) {
      if (!hasIdentityMarker) {
        outLines.push("dicomguard_patient_identity_removed: YES");
        hasIdentityMarker = true;
      }
      outLines.push("END");
      continue;
    }

    if (!item.key || !item.normKey || item.value === undefined) {
      outLines.push(item.raw);
      continue;
    }

    if (item.normKey === "dicomguard_patient_identity_removed") {
      hasIdentityMarker = true;
      outLines.push(item.raw);
      continue;
    }

    if (item.normKey === "file") {
      fileLineIdx = outLines.length;
      outLines.push("file: . 0");
      continue;
    }

    const finding = classifyMrtrixPhi(
      item.key,
      item.normKey,
      item.value,
      profile,
      alreadyDeidentified,
    );
    if (!finding) {
      outLines.push(item.raw);
      continue;
    }

    if (finding.action === "uid-remapped") {
      const mapped = vault.uidMap[item.value] ?? deriveDicomUid(item.value, secret);
      vault.uidMap[item.value] = mapped;
      remappedUids++;
      outLines.push(`${item.key}: ${mapped}`);
      continue;
    }

    if (finding.action === "date-shifted" && profile === "retain-dates-shifted") {
      const isBirth = item.normKey.includes("birth");
      const shifted = shiftMrtrixDate(item.value, shiftDays, isBirth);
      redactedKeys++;
      outLines.push(`${item.key}: ${shifted}`);
      continue;
    }

    const replacement =
      item.normKey.includes("patientname") || item.normKey === "patient_name"
        ? "ANONYMOUS"
        : "[REDACTED]";
    redactedKeys++;
    outLines.push(`${item.key}: ${replacement}`);
  }

  // Recompute self-referential `file: . <byteOffset>` until header byte length converges cleanly
  if (fileLineIdx !== -1) {
    let offsetGuess = 0;
    for (let iter = 0; iter < 4; iter++) {
      outLines[fileLineIdx] = `file: . ${offsetGuess}`;
      const candidateBytes = utf8Encoder.encode(`${outLines.join(newline)}${newline}`);
      if (candidateBytes.byteLength === offsetGuess) break;
      offsetGuess = candidateBytes.byteLength;
    }
  }

  const finalHeaderBytes = utf8Encoder.encode(`${outLines.join(newline)}${newline}`);
  const outputBytes = new Uint8Array(finalHeaderBytes.byteLength + voxelBytes.byteLength);
  outputBytes.set(finalHeaderBytes, 0);
  outputBytes.set(voxelBytes, finalHeaderBytes.byteLength);

  const after = scanMrtrix(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const voxelsPreserved = before.header.voxelSha256 === after.header.voxelSha256;
  const geometryPreserved =
    JSON.stringify(before.header.dimensions) === JSON.stringify(after.header.dimensions) &&
    JSON.stringify(before.header.voxelSizes) === JSON.stringify(after.header.voxelSizes) &&
    before.header.layout === after.header.layout &&
    before.header.datatype === after.header.datatype &&
    before.header.dwSchemeRows === after.header.dwSchemeRows;
  const dataOffsetValid = after.header.voxelOffset === finalHeaderBytes.byteLength;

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
    dataOffsetValid,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleMrtrixText(): string {
  const headerLines = [
    "mrtrix image",
    "dim: 2,2,2,2",
    "vox: 2,2,2,4.5",
    "layout: +0,+1,+2,+3",
    "datatype: UInt8",
    "transform: 1,0,0,-127",
    "transform: 0,1,0,-127",
    "transform: 0,0,1,-72",
    "PatientName: Vance^Elena",
    "PatientID: MRTRIX-193402",
    "PatientBirthDate: 19340512",
    "StudyDate: 20250314",
    "StudyInstanceUID: 1.2.840.113619.2.55.3.604688.20250314",
    "ReferringPhysicianName: Dr. Marcus Bell",
    "InstitutionName: Nordic DWI Center",
    "command_history: mrconvert /home/elena/patients/Vance_Elena/dwi.dcm dwi.mif (version=3.0.4)",
    "comments: Diffusion tractography for Elena Vance",
    "dw_scheme: 0,0,0,0",
    "dw_scheme: 1,0,0,1000",
  ];
  const fileIdx = headerLines.length;
  headerLines.push("file: . 0", "END");

  let offset = 0;
  for (let i = 0; i < 4; i++) {
    headerLines[fileIdx] = `file: . ${offset}`;
    const candidate = `${headerLines.join("\n")}\n`;
    const byteLen = utf8Encoder.encode(candidate).byteLength;
    if (byteLen === offset) break;
    offset = byteLen;
  }
  return `${headerLines.join("\n")}\n`;
}

export function buildSampleMrtrixBytes(): Uint8Array {
  const headerBytes = utf8Encoder.encode(buildSampleMrtrixText());
  const voxels = new Uint8Array(16);
  for (let i = 0; i < voxels.length; i++) {
    voxels[i] = (i * 13 + 7) & 0xff;
  }
  const combined = new Uint8Array(headerBytes.byteLength + voxels.byteLength);
  combined.set(headerBytes, 0);
  combined.set(voxels, headerBytes.byteLength);
  return combined;
}
