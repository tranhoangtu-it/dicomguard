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

export interface InterfileLine {
  raw: string;
  kind: "comment" | "kv" | "blank";
  key?: string;
  value?: string;
  normalizedKey?: string;
}

export interface InterfileInspectResult {
  format: "interfile";
  versionOfKeys: string;
  originatingSystem: string;
  imagingModality: string;
  numberFormat: string;
  bytesPerPixel: number;
  matrixSizes: number[];
  scalingFactorsMm: number[];
  sliceThicknessMm: number | null;
  isotopeName: string;
  radiopharmaceutical: string;
  patientName: string;
  patientId: string;
  studyDate: string;
  nameOfDataFile: string;
  commentCount: number;
  keyValues: Record<string, string>;
  headerSha256: string;
}

export interface InterfilePhiFinding {
  kind: "comment" | "key-value" | "data-file";
  key: string;
  severity: Severity;
  action: "removed" | "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface InterfileScanResult {
  header: InterfileInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: InterfilePhiFinding[];
}

export interface InterfileDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  stripComments?: boolean;
  anonymizeDataFile?: boolean;
}

export interface InterfileDeidentifyResult {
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
  findings: InterfilePhiFinding[];
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const SAFE_PLACEHOLDERS = [
  /^\[redacted\]$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^anonymized\.v$/i,
  /^anonymized\.img$/i,
  /^unknown$/i,
];

const SAFE_PHYSICS_PREFIXES = [
  "interfile",
  "version of keys",
  "image modality",
  "originating system",
  "program",
  "data format",
  "type of data",
  "total number of images",
  "imagedata byte order",
  "process status",
  "number of dimensions",
  "matrix size",
  "number format",
  "number of bytes per pixel",
  "scaling factor",
  "slice thickness",
  "centre-centre slice separation",
  "isotope",
  "radiopharmaceutical",
  "injected dose",
  "quantification units",
  "rescale slope",
  "rescale intercept",
  "energy window",
  "patient orientation",
  "patient rotation",
  "patient identity removed",
  "deidentification method",
];

function decodeInput(input: Uint8Array | string): { text: string; bytes: Uint8Array } {
  if (typeof input === "string") {
    return { text: input, bytes: utf8Encoder.encode(input) };
  }
  return { text: utf8Decoder.decode(input), bytes: input };
}

function normalizeInterfileKey(rawKey: string): string {
  return rawKey.trim().replace(/^!+/, "").replace(/\s+/g, " ").toLowerCase();
}

export function isInterfileText(text: string): boolean {
  const sample = text.slice(0, 2048);
  return /(?:^|\r?\n)\s*!INTERFILE\s*:=/im.test(sample);
}

export function isInterfileBytes(bytes: Uint8Array): boolean {
  const head = utf8Decoder.decode(bytes.subarray(0, Math.min(bytes.byteLength, 2048)));
  return isInterfileText(head);
}

function parseInterfileLines(text: string): InterfileLine[] {
  const rawLines = text.split(/\r?\n/);
  const lines: InterfileLine[] = [];
  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (!trimmed) {
      lines.push({ raw, kind: "blank" });
      continue;
    }
    if (trimmed.startsWith(";")) {
      lines.push({ raw, kind: "comment" });
      continue;
    }
    const sepIdx = raw.indexOf(":=");
    if (sepIdx !== -1) {
      const key = raw.slice(0, sepIdx).trim();
      const value = raw.slice(sepIdx + 2).trim();
      lines.push({
        raw,
        kind: "kv",
        key,
        value,
        normalizedKey: normalizeInterfileKey(key),
      });
      continue;
    }
    lines.push({ raw, kind: "blank" });
  }
  return lines;
}

function isPhysicsSafeKey(normKey: string): boolean {
  return SAFE_PHYSICS_PREFIXES.some((p) => normKey === p || normKey.startsWith(`${p} `));
}

function classifyInterfileKvPhi(
  rawKey: string,
  normKey: string,
  rawVal: string,
  profile: DicomProfile,
  isAlreadyDeidentified: boolean,
): InterfilePhiFinding | null {
  const val = rawVal.trim();
  if (!val || SAFE_PLACEHOLDERS.some((re) => re.test(val))) {
    return null;
  }

  if (normKey === "name of data file") {
    if (/[\\/]/.test(val) || /(?:patient|mrn|sub-|pat_|[A-Z][a-z]+_[A-Z][a-z]+)/.test(val)) {
      return {
        kind: "data-file",
        key: rawKey,
        severity: "high",
        action: "redacted",
        maskedValue: maskDicomValue(val),
        detail: "Data file path or filename exposes patient name, MRN, or local directory layout",
      };
    }
    return null;
  }

  if (isPhysicsSafeKey(normKey)) {
    return null;
  }

  if (normKey.includes("uid")) {
    if (/^2\.25\.\d+$/.test(val)) {
      return null;
    }
    return {
      kind: "key-value",
      key: rawKey,
      severity: "high",
      action: "uid-remapped",
      maskedValue: maskDicomValue(val),
      detail: `Traceable UID field (${rawKey}) should be deterministically remapped`,
    };
  }

  if (normKey === "date of keys" || normKey === "conversion program date") {
    return null;
  }

  if (
    normKey.includes("dob") ||
    normKey.includes("birth") ||
    normKey.includes("study date") ||
    normKey.includes("acquisition date") ||
    normKey.includes("exam date") ||
    normKey === "date"
  ) {
    if (
      isAlreadyDeidentified &&
      profile === "retain-dates-shifted" &&
      /^(?:19|20)\d{2}:\d{2}:\d{2}$/.test(val)
    ) {
      return null;
    }
    return {
      kind: "key-value",
      key: rawKey,
      severity: "high",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: maskDicomValue(val),
      detail: `Clinical date field (${rawKey}) can re-identify patient timeline`,
    };
  }

  if (normKey.includes("study time") || normKey.includes("time of") || normKey === "patient age") {
    return {
      kind: "key-value",
      key: rawKey,
      severity: "medium",
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail: `Timing/demographic field (${rawKey}) should be scrubbed`,
    };
  }

  if (
    normKey.includes("patient name") ||
    normKey.includes("patient id") ||
    normKey.includes("mrn") ||
    normKey.includes("ssn") ||
    normKey.includes("physician") ||
    normKey.includes("doctor") ||
    normKey.includes("operator") ||
    normKey.includes("institution") ||
    normKey.includes("hospital") ||
    normKey.includes("clinic") ||
    normKey.includes("station name") ||
    normKey.includes("study id") ||
    normKey.includes("accession") ||
    normKey.includes("comment") ||
    normKey.includes("description")
  ) {
    const isCritical =
      normKey.includes("patient name") ||
      normKey.includes("patient id") ||
      normKey.includes("mrn") ||
      normKey.includes("ssn");
    return {
      kind: "key-value",
      key: rawKey,
      severity: isCritical ? "critical" : "high",
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail: `Interfile clinical metadata key (${rawKey}) contains direct or indirect PHI`,
    };
  }

  return null;
}

function shiftInterfileDateValue(rawVal: string, shiftDays: number, isBirthDate: boolean): string {
  const digits = rawVal.replace(/\D/g, "");
  if (digits.length !== 8) {
    return "[REDACTED]";
  }
  const shifted = shiftDicomDate(digits, shiftDays, isBirthDate, 2026, true);
  return `${shifted.slice(0, 4)}:${shifted.slice(4, 6)}:${shifted.slice(6, 8)}`;
}

function safeDataFilename(original: string): string {
  const dotIdx = original.lastIndexOf(".");
  const ext = dotIdx > 0 && dotIdx > original.length - 8 ? original.slice(dotIdx) : ".v";
  return `anonymized${ext}`;
}

export function inspectInterfile(input: Uint8Array | string): InterfileInspectResult {
  const { text, bytes } = decodeInput(input);
  if (!isInterfileText(text)) {
    throw new Error("Invalid Interfile header: missing '!INTERFILE :=' declaration");
  }

  const lines = parseInterfileLines(text);
  const keyValues: Record<string, string> = {};
  let commentCount = 0;

  for (const line of lines) {
    if (line.kind === "comment") {
      commentCount++;
      continue;
    }
    if (line.kind === "kv" && line.normalizedKey && line.value !== undefined) {
      keyValues[line.normalizedKey] = line.value;
    }
  }

  const matrixSizes: number[] = [];
  for (let dim = 1; dim <= 4; dim++) {
    const val = keyValues[`matrix size [${dim}]`];
    if (val) {
      const n = Number.parseInt(val, 10);
      if (Number.isFinite(n)) matrixSizes.push(n);
    }
  }

  const scalingFactorsMm: number[] = [];
  for (let dim = 1; dim <= 4; dim++) {
    const val = keyValues[`scaling factor (mm/pixel) [${dim}]`];
    if (val) {
      const n = Number.parseFloat(val);
      if (Number.isFinite(n)) scalingFactorsMm.push(n);
    }
  }

  const sliceRaw = keyValues["slice thickness (pixels)"] ?? keyValues["slice thickness (mm)"];
  const sliceParsed = sliceRaw ? Number.parseFloat(sliceRaw) : Number.NaN;
  const bppParsed = Number.parseInt(keyValues["number of bytes per pixel"] ?? "2", 10);

  return {
    format: "interfile",
    versionOfKeys: keyValues["version of keys"] ?? "",
    originatingSystem: keyValues["originating system"] ?? "",
    imagingModality: keyValues["image modality"] ?? keyValues["type of data"] ?? "",
    numberFormat: keyValues["number format"] ?? "",
    bytesPerPixel: Number.isFinite(bppParsed) ? bppParsed : 2,
    matrixSizes,
    scalingFactorsMm,
    sliceThicknessMm: Number.isFinite(sliceParsed) ? sliceParsed : null,
    isotopeName: keyValues["isotope name"] ?? "",
    radiopharmaceutical: keyValues.radiopharmaceutical ?? "",
    patientName: keyValues["patient name"] ?? "",
    patientId: keyValues["patient id"] ?? "",
    studyDate: keyValues["study date"] ?? "",
    nameOfDataFile: keyValues["name of data file"] ?? "",
    commentCount,
    keyValues,
    headerSha256: sha256HexBytes(bytes),
  };
}

export function scanInterfile(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): InterfileScanResult {
  const { text } = decodeInput(input);
  const header = inspectInterfile(text);
  const lines = parseInterfileLines(text);
  const isAlreadyDeidentified =
    (header.keyValues["patient identity removed"] ?? "").trim().toUpperCase() === "YES";
  const findings: InterfilePhiFinding[] = [];

  for (const line of lines) {
    if (line.kind === "comment") {
      const commentBody = line.raw.trim().slice(1).trim();
      if (commentBody && !/^!INTERFILE$/i.test(commentBody)) {
        findings.push({
          kind: "comment",
          key: ";comment",
          severity: "medium",
          action: "removed",
          maskedValue: maskDicomValue(commentBody),
          detail: "Interfile semicolon comment may contain operator notes or patient identifiers",
        });
      }
      continue;
    }
    if (line.kind === "kv" && line.key && line.normalizedKey && line.value !== undefined) {
      const finding = classifyInterfileKvPhi(
        line.key,
        line.normalizedKey,
        line.value,
        profile,
        isAlreadyDeidentified,
      );
      if (finding) {
        findings.push(finding);
      }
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

export function deidentifyInterfile(
  input: Uint8Array | string,
  options: InterfileDeidentifyOptions = {},
): InterfileDeidentifyResult {
  const { text } = decodeInput(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const stripComments = options.stripComments ?? true;
  const anonymizeDataFile = options.anonymizeDataFile ?? true;
  const vault = createEmptyVault(profile, options.vault);

  const before = scanInterfile(text, profile);
  const lines = parseInterfileLines(text);
  const newline = text.includes("\r\n") ? "\r\n" : "\n";
  const isAlreadyDeidentified =
    (before.header.keyValues["patient identity removed"] ?? "").trim().toUpperCase() === "YES";

  const subjectKey =
    before.header.patientId || before.header.keyValues["study uid"] || "default-interfile";
  const shiftDays = vault.dateShifts[subjectKey] ?? deriveDicomShiftDays(secret, subjectKey);
  if (profile === "retain-dates-shifted") {
    vault.dateShifts[subjectKey] = shiftDays;
  }

  let remappedUids = 0;
  let clearedComments = 0;
  let redactedKeys = 0;
  let hasIdentityRemovedKey = false;
  const outLines: string[] = [];

  for (const line of lines) {
    if (line.kind === "comment") {
      const body = line.raw.trim().slice(1).trim();
      if (stripComments && body && !/^!INTERFILE$/i.test(body)) {
        clearedComments++;
        continue;
      }
      outLines.push(line.raw);
      continue;
    }

    if (line.kind === "kv" && line.key && line.normalizedKey && line.value !== undefined) {
      if (line.normalizedKey === "patient identity removed") {
        hasIdentityRemovedKey = true;
      }
      const finding = classifyInterfileKvPhi(
        line.key,
        line.normalizedKey,
        line.value,
        profile,
        isAlreadyDeidentified,
      );
      if (!finding) {
        outLines.push(line.raw);
        continue;
      }

      if (line.normalizedKey === "name of data file") {
        if (anonymizeDataFile) {
          redactedKeys++;
          outLines.push(`${line.key} := ${safeDataFilename(line.value)}`);
        } else {
          outLines.push(line.raw);
        }
        continue;
      }

      if (finding.action === "uid-remapped") {
        const mapped = vault.uidMap[line.value] ?? deriveDicomUid(line.value, secret);
        vault.uidMap[line.value] = mapped;
        remappedUids++;
        outLines.push(`${line.key} := ${mapped}`);
        continue;
      }

      if (finding.action === "date-shifted" && profile === "retain-dates-shifted") {
        const isBirth = line.normalizedKey.includes("dob") || line.normalizedKey.includes("birth");
        const shifted = shiftInterfileDateValue(line.value, shiftDays, isBirth);
        redactedKeys++;
        outLines.push(`${line.key} := ${shifted}`);
        continue;
      }

      const replacement = line.normalizedKey.includes("name") ? "ANONYMOUS" : "[REDACTED]";
      redactedKeys++;
      outLines.push(`${line.key} := ${replacement}`);
      continue;
    }

    outLines.push(line.raw);
  }

  if (!hasIdentityRemovedKey) {
    while (outLines.length > 0 && outLines[outLines.length - 1] === "") {
      outLines.pop();
    }
    outLines.push("patient identity removed := YES", "");
  }

  const outputText = outLines.join(newline);
  const outputBytes = utf8Encoder.encode(outputText);
  const after = scanInterfile(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const geometryPreserved =
    JSON.stringify(before.header.matrixSizes) === JSON.stringify(after.header.matrixSizes) &&
    JSON.stringify(before.header.scalingFactorsMm) ===
      JSON.stringify(after.header.scalingFactorsMm) &&
    before.header.numberFormat === after.header.numberFormat &&
    before.header.bytesPerPixel === after.header.bytesPerPixel &&
    before.header.isotopeName === after.header.isotopeName &&
    before.header.radiopharmaceutical === after.header.radiopharmaceutical;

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

export function buildSampleInterfileText(): string {
  return [
    "!INTERFILE :=",
    "!version of keys := 3.3",
    "!originating system := Siemens Biograph mCT PET/CT",
    "image modality := PET",
    "; Acquired for Dr. Emily Brooks on scanner NM-PET02; Patient Eleanor Vance (MRN-88412)",
    "!patient name := Vance^Eleanor",
    "!patient id := MRN-88412",
    "patient dob := 1941:08:14",
    "!study date := 2026:05:14",
    "!study time := 10:15:30",
    "study uid := 1.2.840.113619.2.131.604688433.901",
    "institution name := St. Jude Molecular Imaging",
    "referring physician := Dr. Emily Brooks",
    "!name of data file := /data/pet/Vance_Eleanor_MRN88412_FDG.v",
    "data format := image",
    "imagedata byte order := LITTLEENDIAN",
    "number of dimensions := 3",
    "!matrix size [1] := 256",
    "!matrix size [2] := 256",
    "!matrix size [3] := 109",
    "!number format := float",
    "!number of bytes per pixel := 4",
    "scaling factor (mm/pixel) [1] := 3.1818",
    "scaling factor (mm/pixel) [2] := 3.1818",
    "scaling factor (mm/pixel) [3] := 2.0270",
    "slice thickness (pixels) := 1",
    "isotope name := F-18",
    "radiopharmaceutical := Fluorodeoxyglucose (FDG)",
    "injected dose (MBq) := 370.0",
    "quantification units := Bq/ml",
    "",
  ].join("\n");
}

export function buildSampleInterfileBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleInterfileText());
}
