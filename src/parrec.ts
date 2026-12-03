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

export interface ParRecLine {
  raw: string;
  kind: "banner" | "comment" | "kv" | "image-row" | "blank";
  keyPrefix?: string;
  key?: string;
  separator?: string;
  value?: string;
  normalizedKey?: string;
}

export interface ParRecInspectResult {
  format: "parrec";
  version: string;
  patientName: string;
  patientId: string;
  examinationName: string;
  examinationDateTime: string;
  protocolName: string;
  seriesType: string;
  patientPosition: string;
  technique: string;
  scanDurationSec: number | null;
  maxSlices: number | null;
  maxEchoes: number | null;
  maxDynamics: number | null;
  repetitionTimeMs: string;
  fovMm: string;
  imageRowCount: number;
  commentCount: number;
  keyValues: Record<string, string>;
  headerSha256: string;
}

export interface ParRecPhiFinding {
  kind: "comment" | "key-value";
  key: string;
  severity: Severity;
  action: "removed" | "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface ParRecScanResult {
  header: ParRecInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: ParRecPhiFinding[];
}

export interface ParRecDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  stripComments?: boolean;
}

export interface ParRecDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  clearedComments: number;
  redactedKeys: number;
  geometryPreserved: boolean;
  findings: ParRecPhiFinding[];
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const SAFE_PLACEHOLDERS = [
  /^\[redacted\]$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^unknown$/i,
  /^1900\.01\.01$/,
  /^19000101$/,
];

const STRUCTURAL_COMMENT_PATTERNS = [
  /^#+\s*$/,
  /^#\s*===.*===\s*$/,
  /^#\s*CLINICAL TRYOUT/i,
  /^#\s*Research image export tool/i,
  /^#\s*The rest of this file/i,
  /^#\s*Legend\b/i,
  /^#\s*sl\s+ec\s+dyn/i,
  /^#\s*\(integer\)/i,
  /^#\s*dicomguard patient identity removed\b/i,
];

const SAFE_PHYSICS_PREFIXES = [
  "protocol name",
  "series type",
  "acquisition nr",
  "reconstruction nr",
  "scan duration",
  "max. number of",
  "patient position",
  "preparation direction",
  "technique",
  "scan resolution",
  "scan mode",
  "repetition time",
  "fov",
  "water fat shift",
  "angulation",
  "off centre",
  "flow compensation",
  "presaturation",
  "phase encoding velocity",
  "mtc",
  "spir",
  "epi factor",
  "dynamic scan",
  "diffusion",
  "nr of averages",
  "slice thickness",
  "slice gap",
];

function decodeInput(input: Uint8Array | string): { text: string; bytes: Uint8Array } {
  if (typeof input === "string") {
    return { text: input, bytes: utf8Encoder.encode(input) };
  }
  return { text: utf8Decoder.decode(input), bytes: input };
}

function normalizeParRecKey(rawKey: string): string {
  return rawKey
    .replace(/\[.*?\]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

function isSafePlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(trimmed)) return true;
  if (/^2\.25\.\d+$/.test(trimmed)) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(trimmed));
}

function isStructuralComment(line: string): boolean {
  const trimmed = line.trim();
  return STRUCTURAL_COMMENT_PATTERNS.some((re) => re.test(trimmed));
}

export function isParRecText(text: string): boolean {
  const sample = text.slice(0, 4096);
  const hasBanner =
    /#\s*===\s*DATA DESCRIPTION FILE\s*===/i.test(sample) ||
    /Research image export tool\s+V\d+(?:\.\d+)?/i.test(sample);
  const hasParKv = /(?:^|\r?\n)\.\s+Patient name\s*:/im.test(sample);
  const hasExamKv = /(?:^|\r?\n)\.\s+Examination name\s*:/im.test(sample);
  return (hasBanner && (hasParKv || hasExamKv)) || (hasParKv && hasExamKv);
}

export function isParRecBytes(bytes: Uint8Array): boolean {
  const head = utf8Decoder.decode(bytes.subarray(0, Math.min(bytes.byteLength, 4096)));
  return isParRecText(head);
}

function parseParRecLines(text: string): ParRecLine[] {
  const rawLines = text.split(/\r?\n/);
  const lines: ParRecLine[] = [];
  let inImageTable = false;

  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (!trimmed) {
      lines.push({ raw, kind: "blank" });
      continue;
    }
    if (/^#\s*===\s*IMAGE INFORMATION\s*===/i.test(trimmed)) {
      inImageTable = true;
      lines.push({ raw, kind: "banner" });
      continue;
    }
    if (/^#\s*===\s*END OF DATA DESCRIPTION FILE\s*===/i.test(trimmed)) {
      inImageTable = false;
      lines.push({ raw, kind: "banner" });
      continue;
    }
    if (trimmed.startsWith("#")) {
      lines.push({
        raw,
        kind: isStructuralComment(trimmed) ? "banner" : "comment",
      });
      continue;
    }
    if (!inImageTable && trimmed.startsWith(".")) {
      const m = raw.match(/^(\.\s+)([^:]+?)(\s*:\s*)(.*)$/);
      if (m) {
        const keyPrefix = m[1] ?? ".    ";
        const key = (m[2] ?? "").trimEnd();
        const separator = m[3] ?? ":   ";
        const value = (m[4] ?? "").trim();
        lines.push({
          raw,
          kind: "kv",
          keyPrefix,
          key,
          separator,
          value,
          normalizedKey: normalizeParRecKey(key),
        });
        continue;
      }
    }
    if (inImageTable && /^-?\d/.test(trimmed)) {
      lines.push({ raw, kind: "image-row" });
      continue;
    }
    lines.push({ raw, kind: "blank" });
  }
  return lines;
}

function classifyParRecKvPhi(
  rawKey: string,
  normKey: string,
  value: string,
  profile: DicomProfile,
  alreadyDeidentified: boolean,
): ParRecPhiFinding | null {
  if (!value || isSafePlaceholder(value)) return null;
  if (SAFE_PHYSICS_PREFIXES.some((prefix) => normKey.startsWith(prefix))) {
    return null;
  }

  if (
    normKey.includes("study instance uid") ||
    normKey.includes("series instance uid") ||
    normKey === "study uid"
  ) {
    return {
      kind: "key-value",
      key: rawKey,
      severity: "medium",
      action: "uid-remapped",
      maskedValue: maskDicomValue(value),
      detail: `PAR/REC header UID (${rawKey}) requires deterministic 2.25.* UID remapping`,
    };
  }

  if (
    normKey.includes("birthdate") ||
    normKey.includes("birth date") ||
    normKey.includes("date/time") ||
    normKey.includes("study date") ||
    normKey.includes("exam date") ||
    normKey.includes("acquisition date")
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
      detail: `PAR/REC date metadata (${rawKey}) contains temporal PHI`,
    };
  }

  if (
    normKey.includes("institution") ||
    normKey.includes("station name") ||
    normKey.includes("manufacturer")
  ) {
    if (profile === "retain-device") return null;
    return {
      kind: "key-value",
      key: rawKey,
      severity: "low",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: `PAR/REC site/device field (${rawKey}) identifies scanning facility`,
    };
  }

  if (
    normKey === "patient name" ||
    normKey === "patient id" ||
    normKey === "examination name" ||
    normKey === "operator" ||
    normKey.includes("physician") ||
    normKey.includes("referring") ||
    normKey.includes("clinical trial") ||
    normKey.includes("patient age") ||
    normKey.includes("comment") ||
    normKey.includes("study description")
  ) {
    return {
      kind: "key-value",
      key: rawKey,
      severity: normKey.includes("patient") ? "critical" : "high",
      action: "redacted",
      maskedValue: maskDicomValue(value),
      detail: `PAR/REC clinical field (${rawKey}) contains direct or indirect PHI`,
    };
  }

  return null;
}

function shiftParRecDateValue(rawVal: string, shiftDays: number, isBirthDate: boolean): string {
  const m = rawVal.trim().match(/^(\d{4})([./-]?)(\d{2})\2(\d{2})(.*)$/);
  if (!m) return "[REDACTED]";
  const year = Number.parseInt(m[1] ?? "0", 10);
  const sep = m[2] || ".";
  if (isBirthDate && year > 0 && new Date().getUTCFullYear() - year > 89) {
    return `1900${sep}01${sep}01`;
  }
  const compact = `${m[1]}${m[3]}${m[4]}`;
  const shifted = shiftDicomDate(compact, shiftDays);
  const formattedDate = `${shifted.slice(0, 4)}${sep}${shifted.slice(4, 6)}${sep}${shifted.slice(6, 8)}`;
  const trailing = m[5] ?? "";
  if (trailing.includes("/")) {
    return `${formattedDate} / 00:00:00`;
  }
  return `${formattedDate}${trailing}`;
}

export function inspectParRec(input: Uint8Array | string): ParRecInspectResult {
  const { text, bytes } = decodeInput(input);
  if (!isParRecText(text)) {
    throw new Error("Invalid Philips PAR/REC header: missing DATA DESCRIPTION / Patient-Exam keys");
  }
  const lines = parseParRecLines(text);
  const keyValues: Record<string, string> = {};
  let version = "";
  let commentCount = 0;
  let imageRowCount = 0;

  for (const line of lines) {
    if (line.kind === "banner") {
      const verMatch = line.raw.match(/Research image export tool\s+(V\d+(?:\.\d+)?)/i);
      if (verMatch?.[1]) version = verMatch[1];
    } else if (line.kind === "comment") {
      commentCount++;
    } else if (line.kind === "image-row") {
      imageRowCount++;
    } else if (line.kind === "kv" && line.normalizedKey && line.value !== undefined) {
      keyValues[line.normalizedKey] = line.value;
    }
  }

  const scanDur = keyValues["scan duration"]
    ? Number.parseFloat(keyValues["scan duration"])
    : Number.NaN;
  const maxSlicesRaw =
    keyValues["max. number of slices/locations"] ?? keyValues["max. number of slices"];
  const maxSlices = maxSlicesRaw ? Number.parseInt(maxSlicesRaw, 10) : Number.NaN;
  const maxEchoes = keyValues["max. number of echoes"]
    ? Number.parseInt(keyValues["max. number of echoes"], 10)
    : Number.NaN;
  const maxDynamics = keyValues["max. number of dynamics"]
    ? Number.parseInt(keyValues["max. number of dynamics"], 10)
    : Number.NaN;

  return {
    format: "parrec",
    version: version || "V4.2",
    patientName: keyValues["patient name"] ?? "",
    patientId: keyValues["patient id"] ?? "",
    examinationName: keyValues["examination name"] ?? "",
    examinationDateTime: keyValues["examination date/time"] ?? "",
    protocolName: keyValues["protocol name"] ?? "",
    seriesType: keyValues["series type"] ?? "",
    patientPosition: keyValues["patient position"] ?? "",
    technique: keyValues.technique ?? "",
    scanDurationSec: Number.isFinite(scanDur) ? scanDur : null,
    maxSlices: Number.isFinite(maxSlices) ? maxSlices : null,
    maxEchoes: Number.isFinite(maxEchoes) ? maxEchoes : null,
    maxDynamics: Number.isFinite(maxDynamics) ? maxDynamics : null,
    repetitionTimeMs: keyValues["repetition time"] ?? "",
    fovMm: keyValues.fov ?? "",
    imageRowCount,
    commentCount,
    keyValues,
    headerSha256: sha256HexBytes(bytes),
  };
}

export function scanParRec(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): ParRecScanResult {
  const { text } = decodeInput(input);
  const header = inspectParRec(text);
  const lines = parseParRecLines(text);
  const alreadyDeidentified = lines.some(
    (l) => l.kind === "banner" && /dicomguard patient identity removed\s*:\s*yes/i.test(l.raw),
  );
  const findings: ParRecPhiFinding[] = [];

  for (const line of lines) {
    if (line.kind === "comment") {
      findings.push({
        kind: "comment",
        key: "#comment",
        severity: "medium",
        action: "removed",
        maskedValue: maskDicomValue(line.raw.replace(/^#+\s*/, "").trim() || "#"),
        detail: "PAR/REC free-text comment line may contain clinical notes or operator PHI",
      });
      continue;
    }
    if (line.kind === "kv" && line.key && line.normalizedKey && line.value !== undefined) {
      const finding = classifyParRecKvPhi(
        line.key,
        line.normalizedKey,
        line.value,
        profile,
        alreadyDeidentified,
      );
      if (finding) findings.push(finding);
    }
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

export function deidentifyParRec(
  input: Uint8Array | string,
  options: ParRecDeidentifyOptions = {},
): ParRecDeidentifyResult {
  const { text } = decodeInput(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-parrec-key";
  const stripComments = options.stripComments ?? true;
  const vault: UidVaultData = options.vault ? { ...options.vault } : createEmptyVault(profile);

  const before = scanParRec(text, profile);
  const lines = parseParRecLines(text);
  const newline = text.includes("\r\n") ? "\r\n" : "\n";
  const alreadyDeidentified = lines.some(
    (l) => l.kind === "banner" && /dicomguard patient identity removed\s*:\s*yes/i.test(l.raw),
  );

  const subjectKey = before.header.patientId || before.header.patientName || "default-parrec";
  const shiftDays = vault.dateShifts[subjectKey] ?? deriveDicomShiftDays(subjectKey, secret);
  vault.dateShifts[subjectKey] = shiftDays;

  let remappedUids = 0;
  let clearedComments = 0;
  let redactedKeys = 0;
  let hasIdentityMarker = alreadyDeidentified;
  const outLines: string[] = [];

  for (const line of lines) {
    if (line.kind === "comment") {
      if (stripComments) {
        clearedComments++;
        continue;
      }
      outLines.push(line.raw);
      continue;
    }

    if (line.kind === "banner") {
      if (
        /^#\s*===\s*END OF DATA DESCRIPTION FILE\s*===/i.test(line.raw.trim()) &&
        !hasIdentityMarker
      ) {
        outLines.push("#  dicomguard patient identity removed : YES");
        hasIdentityMarker = true;
      }
      outLines.push(line.raw);
      continue;
    }

    if (line.kind === "kv" && line.key && line.normalizedKey && line.value !== undefined) {
      const finding = classifyParRecKvPhi(
        line.key,
        line.normalizedKey,
        line.value,
        profile,
        alreadyDeidentified,
      );
      if (!finding) {
        outLines.push(line.raw);
        continue;
      }

      const prefix = line.keyPrefix ?? ".    ";
      const sep = line.separator ?? ":   ";

      if (finding.action === "uid-remapped") {
        const mapped = vault.uidMap[line.value] ?? deriveDicomUid(line.value, secret);
        vault.uidMap[line.value] = mapped;
        remappedUids++;
        outLines.push(`${prefix}${line.key}${sep}${mapped}`);
        continue;
      }

      if (finding.action === "date-shifted" && profile === "retain-dates-shifted") {
        const isBirth = line.normalizedKey.includes("birth");
        const shifted = shiftParRecDateValue(line.value, shiftDays, isBirth);
        redactedKeys++;
        outLines.push(`${prefix}${line.key}${sep}${shifted}`);
        continue;
      }

      const replacement = line.normalizedKey.includes("name") ? "ANONYMOUS" : "[REDACTED]";
      redactedKeys++;
      outLines.push(`${prefix}${line.key}${sep}${replacement}`);
      continue;
    }

    outLines.push(line.raw);
  }

  if (!hasIdentityMarker) {
    outLines.push("#  dicomguard patient identity removed : YES");
  }

  const outputText = outLines.join(newline);
  const outputBytes = utf8Encoder.encode(outputText);
  const after = scanParRec(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const geometryPreserved =
    before.header.protocolName === after.header.protocolName &&
    before.header.technique === after.header.technique &&
    before.header.scanDurationSec === after.header.scanDurationSec &&
    before.header.maxSlices === after.header.maxSlices &&
    before.header.maxEchoes === after.header.maxEchoes &&
    before.header.repetitionTimeMs === after.header.repetitionTimeMs &&
    before.header.fovMm === after.header.fovMm &&
    before.header.imageRowCount === after.header.imageRowCount;

  return {
    outputText,
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    clearedComments,
    redactedKeys,
    geometryPreserved,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleParRecText(): string {
  return [
    "# === DATA DESCRIPTION FILE ======================================================",
    "# CLINICAL TRYOUT             Research image export tool     V4.2",
    "#",
    ".    Patient name                       :   Vance^Elena",
    ".    Patient ID                         :   PAR-MRN-193402",
    ".    Patient birthdate                  :   1934.05.12",
    ".    Examination name                   :   BRAIN_T1W_Vance_20250314",
    ".    Protocol name                      :   T1W_3D_TFE_1mm",
    ".    Examination date/time              :   2025.03.14 / 09:42:18",
    ".    Series Type                        :   Image   MRSERIES",
    ".    Acquisition nr                     :   3",
    ".    Reconstruction nr                  :   1",
    ".    Scan Duration [sec]                :   284.50",
    ".    Max. number of cardiac phases      :   1",
    ".    Max. number of echoes              :   1",
    ".    Max. number of slices/locations    :   170",
    ".    Max. number of dynamics            :   1",
    ".    Patient position                   :   Head First Supine",
    ".    Preparation direction              :   Anterior-Posterior",
    ".    Technique                          :   T1TFE",
    ".    FOV (ap,fh,rl) [mm]                :   240.00  240.00  170.00",
    ".    Repetition time [ms]               :   8.120",
    ".    Water Fat shift [pixels]           :   1.842",
    ".    Operator                           :   Tech_Harbor_M",
    ".    Institution name                   :   Nordic MRI Research Unit",
    ".    Referring physician                :   Dr. Marcus Bell",
    "# Clinical note: Follow-up scan ordered for Elena Vance (ID PAR-MRN-193402)",
    "# === IMAGE INFORMATION ==========================================================",
    "#  sl ec  dyn ph ty    idx pix scan% rec_size        (re)scale   window        fh  ap  rl",
    "  1   1    1  1  0 2     0  16    95     256 256  0.0 1.412   1.0 0.0   500 1000  -12.50  0.00  0.00",
    "  2   1    1  1  0 2     1  16    95     256 256  0.0 1.412   1.0 0.0   500 1000  -11.50  0.00  0.00",
    "# === END OF DATA DESCRIPTION FILE ===============================================",
    "",
  ].join("\n");
}

export function buildSampleParRecBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleParRecText());
}
