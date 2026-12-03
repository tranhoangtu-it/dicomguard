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

export interface TckInspectResult {
  format: "tck";
  datatype: string;
  count: number;
  totalCount: number;
  method: string;
  stepSize: string;
  patientName: string;
  patientId: string;
  studyDate: string;
  commandHistoryCount: number;
  commentCount: number;
  headerByteLength: number;
  streamlineOffset: number;
  streamlineByteLength: number;
  streamlineSha256: string;
  keyValues: Record<string, string>;
}

export interface TckPhiFinding {
  kind: "command-history" | "comment" | "key-value" | "file-path";
  key: string;
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface TckScanResult {
  header: TckInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: TckPhiFinding[];
}

export interface TckDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface TckDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  redactedKeys: number;
  streamlinesPreserved: boolean;
  geometryPreserved: boolean;
  dataOffsetValid: boolean;
  streamlineSha256: string;
  findings: TckPhiFinding[];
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
  /^\/redacted\//i,
];

const SAFE_TCK_KEYS = new Set([
  "datatype",
  "count",
  "total_count",
  "file",
  "method",
  "step_size",
  "output_step_size",
  "downsample_factor",
  "fod_power",
  "init_threshold",
  "max_angle",
  "max_num_attempts",
  "max_num_tracks",
  "max_trials",
  "min_dist",
  "rk4",
  "threshold",
  "unidirectional",
  "mrtrix_version",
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
  if (!headStr.startsWith("mrtrix tracks\n") && !headStr.startsWith("mrtrix tracks\r\n")) {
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

export function isTckText(text: string): boolean {
  const head = text.slice(0, 4096);
  return (
    (head.startsWith("mrtrix tracks\n") || head.startsWith("mrtrix tracks\r\n")) &&
    /(?:^|\r?\n)END(?:\r?\n|$)/.test(head)
  );
}

export function isTckBytes(bytes: Uint8Array): boolean {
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
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }
  return rawLines.map((raw) => {
    const trimmed = raw.trim();
    if (trimmed === "END") {
      return { raw, isEnd: true };
    }
    const colonIdx = raw.indexOf(":");
    if (colonIdx > 0 && trimmed !== "mrtrix tracks") {
      const key = raw.slice(0, colonIdx).trim();
      const value = raw.slice(colonIdx + 1).trim();
      return { raw, key, normKey: key.toLowerCase(), value, isEnd: false };
    }
    return { raw, isEnd: false };
  });
}

function hasWorkstationPath(value: string): boolean {
  return /(?:^|\s)(?:[A-Za-z]:\\|\/(?:Users|home|var|data|Volumes|mnt)\/)/i.test(value);
}

function classifyTckPhi(
  rawKey: string,
  normKey: string,
  value: string,
  profile: DicomProfile,
  alreadyDeidentified: boolean,
): TckPhiFinding | null {
  if (!value || isSafePlaceholder(value)) return null;
  if (SAFE_TCK_KEYS.has(normKey)) return null;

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
      detail: `MRtrix .tck header UID (${rawKey}) requires deterministic 2.25.* remapping`,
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
      detail: `MRtrix .tck date field (${rawKey}) contains temporal PHI`,
    };
  }

  if (normKey === "command_history") {
    return {
      kind: "command-history",
      key: rawKey,
      severity: "medium",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: "MRtrix .tck command_history may embed local operator paths or patient folder names",
    };
  }

  if (normKey === "comments" || normKey === "comment") {
    return {
      kind: "comment",
      key: rawKey,
      severity: "high",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: "MRtrix .tck header comments may contain patient names or clinical identifiers",
    };
  }

  if (
    normKey === "roi" ||
    normKey === "seed" ||
    normKey === "act" ||
    normKey === "source_file" ||
    hasWorkstationPath(value)
  ) {
    return {
      kind: "file-path",
      key: rawKey,
      severity: "medium",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: `MRtrix .tck tracking field (${rawKey}) exposes workstation path or ROI filename`,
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
      detail: `MRtrix .tck site metadata (${rawKey}) identifies scanning facility`,
    };
  }

  if (
    normKey.includes("patient") ||
    normKey.includes("subject") ||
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
      severity: normKey.includes("patient") || normKey.includes("subject") ? "critical" : "high",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: `MRtrix .tck clinical header field (${rawKey}) contains direct or indirect PHI`,
    };
  }

  return null;
}

function shiftTckDate(rawVal: string, shiftDays: number, isBirthDate: boolean): string {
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

export function inspectTck(input: Uint8Array | string): TckInspectResult {
  const bytes = decodeInputBytes(input);
  const found = findHeaderEnd(bytes);
  if (!found) {
    throw new Error("Invalid MRtrix .tck header: missing 'mrtrix tracks' or 'END' marker");
  }
  const parsed = parseHeaderLines(found.headerText);
  const keyValues: Record<string, string> = {};
  let commandHistoryCount = 0;
  let commentCount = 0;
  let fileOffset = found.headerByteEnd;

  for (const item of parsed) {
    if (!item.key || !item.normKey || item.value === undefined) continue;
    if (item.normKey === "command_history") {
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

  const streamlineBytes = bytes.subarray(fileOffset);
  return {
    format: "tck",
    datatype: keyValues.datatype ?? "",
    count: Number.parseInt(keyValues.count ?? "0", 10) || 0,
    totalCount: Number.parseInt(keyValues.total_count ?? keyValues.count ?? "0", 10) || 0,
    method: keyValues.method ?? "",
    stepSize: keyValues.step_size ?? "",
    patientName: keyValues.patientname ?? keyValues.patient_name ?? "",
    patientId: keyValues.patientid ?? keyValues.patient_id ?? "",
    studyDate: keyValues.studydate ?? keyValues.study_date ?? "",
    commandHistoryCount,
    commentCount,
    headerByteLength: found.headerByteEnd,
    streamlineOffset: fileOffset,
    streamlineByteLength: streamlineBytes.byteLength,
    streamlineSha256: sha256HexBytes(streamlineBytes),
    keyValues,
  };
}

export function scanTck(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): TckScanResult {
  const bytes = decodeInputBytes(input);
  const header = inspectTck(bytes);
  const found = findHeaderEnd(bytes);
  if (!found) {
    throw new Error("Invalid MRtrix .tck header");
  }
  const parsed = parseHeaderLines(found.headerText);
  const alreadyDeidentified =
    (header.keyValues.dicomguard_patient_identity_removed ?? "").toUpperCase() === "YES";
  const findings: TckPhiFinding[] = [];

  for (const item of parsed) {
    if (!item.key || !item.normKey || item.value === undefined) continue;
    const f = classifyTckPhi(item.key, item.normKey, item.value, profile, alreadyDeidentified);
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

export function deidentifyTck(
  input: Uint8Array | string,
  options: TckDeidentifyOptions = {},
): TckDeidentifyResult {
  const origBytes = decodeInputBytes(input);
  const found = findHeaderEnd(origBytes);
  if (!found) {
    throw new Error("Invalid MRtrix .tck header: missing 'mrtrix tracks' or 'END' marker");
  }

  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-tck-key";
  const vault: UidVaultData = options.vault ? { ...options.vault } : createEmptyVault(profile);

  const before = scanTck(origBytes, profile);
  const streamlineBytes = origBytes.subarray(before.header.streamlineOffset);
  const newline = found.headerText.includes("\r\n") ? "\r\n" : "\n";
  const parsed = parseHeaderLines(found.headerText);
  const alreadyDeidentified =
    (before.header.keyValues.dicomguard_patient_identity_removed ?? "").toUpperCase() === "YES";

  const subjectKey = before.header.patientId || before.header.patientName || "default-tck";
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

    const finding = classifyTckPhi(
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
      const shifted = shiftTckDate(item.value, shiftDays, isBirth);
      redactedKeys++;
      outLines.push(`${item.key}: ${shifted}`);
      continue;
    }

    const replacement =
      item.normKey.includes("patientname") || item.normKey === "patient_name"
        ? "ANONYMOUS"
        : finding.kind === "file-path"
          ? "/redacted/tractography"
          : "[REDACTED]";
    redactedKeys++;
    outLines.push(`${item.key}: ${replacement}`);
  }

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
  const outputBytes = new Uint8Array(finalHeaderBytes.byteLength + streamlineBytes.byteLength);
  outputBytes.set(finalHeaderBytes, 0);
  outputBytes.set(streamlineBytes, finalHeaderBytes.byteLength);

  const after = scanTck(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const streamlinesPreserved = before.header.streamlineSha256 === after.header.streamlineSha256;
  const geometryPreserved =
    before.header.datatype === after.header.datatype &&
    before.header.count === after.header.count &&
    before.header.totalCount === after.header.totalCount &&
    before.header.method === after.header.method &&
    before.header.stepSize === after.header.stepSize;
  const dataOffsetValid = after.header.streamlineOffset === finalHeaderBytes.byteLength;

  return {
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    redactedKeys,
    streamlinesPreserved,
    geometryPreserved,
    dataOffsetValid,
    streamlineSha256: after.header.streamlineSha256,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleTckText(): string {
  const headerLines = [
    "mrtrix tracks",
    "datatype: Float32LE",
    "count: 1",
    "total_count: 1",
    "method: iFOD2",
    "step_size: 1.0",
    "max_angle: 45",
    "threshold: 0.1",
    "mrtrix_version: 3.0.4",
    "PatientName: Vance^Elena",
    "PatientID: TCK-193402",
    "PatientBirthDate: 19330514",
    "StudyDate: 20250412",
    "StudyInstanceUID: 1.2.840.113619.2.55.3.604688.20250412",
    "ReferringPhysicianName: Dr. Marcus Bell",
    "InstitutionName: Nordic DTI Connectome Lab",
    "roi: include /home/elena/patients/Vance_Elena/corticospinal_seed.mif",
    "command_history: tckgen /home/elena/patients/Vance_Elena/fod.mif cst.tck -algorithm iFOD2",
    "comments: Corticospinal tractography for Elena Vance",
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

export function buildSampleTckBytes(): Uint8Array {
  const headerBytes = utf8Encoder.encode(buildSampleTckText());
  // 1 streamline of 3 XYZ vertices + 1 NaN-NaN-NaN delimiter tuple = 4 * 3 float32 = 48 bytes
  const payload = new Uint8Array(48);
  const view = new DataView(payload.buffer);
  const coords = [
    10.5,
    -22.25,
    18.0,
    11.0,
    -21.5,
    22.5,
    11.5,
    -20.75,
    27.0,
    Number.NaN,
    Number.NaN,
    Number.NaN,
  ];
  for (let i = 0; i < coords.length; i++) {
    view.setFloat32(i * 4, coords[i] ?? 0, true);
  }
  const combined = new Uint8Array(headerBytes.byteLength + payload.byteLength);
  combined.set(headerBytes, 0);
  combined.set(payload, headerBytes.byteLength);
  return combined;
}
