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

export interface NrrdHeaderInspectResult {
  magic: string;
  detachedHeader: boolean;
  type: string;
  dimension: number;
  space: string;
  sizes: number[];
  spaceDirections: string;
  spaceOrigin: string;
  kinds: string;
  endian: string;
  encoding: string;
  dataFile: string;
  comments: string[];
  keyValues: Record<string, string>;
  headerByteLength: number;
  voxelByteLength: number;
  voxelSha256: string;
}

export interface NrrdPhiFinding {
  kind: "comment" | "key-value" | "data-file";
  key: string;
  severity: Severity;
  action: "removed" | "replaced" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface NrrdScanResult {
  header: NrrdHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: NrrdPhiFinding[];
}

export interface NrrdDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  stripComments?: boolean;
}

export interface NrrdDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  clearedComments: number;
  redactedKeys: number;
  findings: NrrdPhiFinding[];
  vault: UidVaultData;
  voxelSha256Before: string;
  voxelSha256After: string;
  voxelPayloadPreserved: boolean;
}

const latinDecoder = new TextDecoder("latin1");
const utf8Encoder = new TextEncoder();

const UID_KEY_PATTERNS = ["instanceuid", "uid"];
const DATE_KEY_PATTERNS = ["studydate", "seriesdate", "acquisitiondate", "contentdate", "date"];
const SENSITIVE_KEY_PREFIXES = [
  "dicom.patient",
  "dicom.institution",
  "dicom.referringphysician",
  "dicom.performingphysician",
  "dicom.operatorsname",
  "dicom.accessionnumber",
  "dicom.studyid",
  "dicom.studydescription",
  "dicom.seriesdescription",
  "dicom.device",
  "dicom.stationname",
  "patient",
  "subject",
  "institution",
  "hospital",
  "physician",
  "doctor",
  "operator",
  "accession",
  "mrn",
  "dob",
  "birth",
  "ssn",
];

function isAlreadyCleanMarker(value: string): boolean {
  const t = value.trim();
  if (!t) return true;
  if (t === "[REDACTED]" || t === "ANONYMOUS" || t === "clean-volume.raw") return true;
  if (/^2\.25\.\d+$/.test(t)) return true;
  return false;
}

function classifyNrrdKey(key: string): "uid" | "date" | "dob" | "phi" | "safe" {
  const lower = key.trim().toLowerCase();
  if (lower.includes("patientidentityremoved")) {
    return "safe";
  }
  if (lower.startsWith("segment") || lower === "modality") {
    return "safe";
  }
  if (lower.includes("birthdate") || lower === "dob" || lower.includes("birth")) {
    return "dob";
  }
  if (UID_KEY_PATTERNS.some((suffix) => lower.endsWith(suffix))) {
    return "uid";
  }
  if (DATE_KEY_PATTERNS.some((d) => lower.endsWith(d))) {
    return "date";
  }
  if (SENSITIVE_KEY_PREFIXES.some((p) => lower.startsWith(p) || lower.includes(`.${p}`))) {
    return "phi";
  }
  return "safe";
}

function isSensitiveDataFileName(filename: string): boolean {
  const t = filename.trim();
  if (!t || isAlreadyCleanMarker(t)) return false;
  if (/\b(?:mrn|ssn|dob|patient|subject)\b/i.test(t)) return true;
  if (/[A-Z][a-z]+[_-][A-Z][a-z]+/.test(t)) return true;
  return false;
}

export function isNrrdBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 9) return false;
  const head = latinDecoder.decode(bytes.subarray(0, 9));
  return /^NRRD000[1-5](?:\r|\n)/.test(head);
}

function findHeaderSplit(bytes: Uint8Array): {
  headerText: string;
  headerEnd: number;
  newline: "\r\n" | "\n";
  detached: boolean;
} {
  if (!isNrrdBytes(bytes)) {
    throw new Error("Input buffer is not a valid NRRD0001..NRRD0005 neuroimaging file.");
  }

  // Locate first blank line: \n\n or \r\n\r\n
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0x0a && i + 1 < bytes.byteLength && bytes[i + 1] === 0x0a) {
      return {
        headerText: latinDecoder.decode(bytes.subarray(0, i)),
        headerEnd: i + 2,
        newline: "\n",
        detached: false,
      };
    }
    if (
      bytes[i] === 0x0d &&
      i + 3 < bytes.byteLength &&
      bytes[i + 1] === 0x0a &&
      bytes[i + 2] === 0x0d &&
      bytes[i + 3] === 0x0a
    ) {
      return {
        headerText: latinDecoder.decode(bytes.subarray(0, i)),
        headerEnd: i + 4,
        newline: "\r\n",
        detached: false,
      };
    }
  }

  return {
    headerText: latinDecoder.decode(bytes),
    headerEnd: bytes.byteLength,
    newline: "\n",
    detached: true,
  };
}

interface ParsedHeaderLine {
  kind: "magic" | "comment" | "field" | "kv" | "raw";
  raw: string;
  key?: string;
  value?: string;
}

function parseHeaderLines(headerText: string): ParsedHeaderLine[] {
  const lines = headerText.split(/\r?\n/);
  const parsed: ParsedHeaderLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? "";
    if (i === 0 && /^NRRD000[1-5]$/.test(raw.trim())) {
      parsed.push({ kind: "magic", raw: raw.trim() });
      continue;
    }
    if (raw.startsWith("#")) {
      parsed.push({ kind: "comment", raw });
      continue;
    }
    const kvIdx = raw.indexOf(":=");
    if (kvIdx !== -1) {
      parsed.push({
        kind: "kv",
        raw,
        key: raw.slice(0, kvIdx).trim(),
        value: raw.slice(kvIdx + 2).trim(),
      });
      continue;
    }
    const fieldIdx = raw.indexOf(":");
    if (fieldIdx !== -1) {
      parsed.push({
        kind: "field",
        raw,
        key: raw.slice(0, fieldIdx).trim(),
        value: raw.slice(fieldIdx + 1).trim(),
      });
      continue;
    }
    parsed.push({ kind: "raw", raw });
  }
  return parsed;
}

export function inspectNrrd(bytes: Uint8Array): NrrdHeaderInspectResult {
  const { headerText, headerEnd, detached } = findHeaderSplit(bytes);
  const parsedLines = parseHeaderLines(headerText);
  const voxelPayload = bytes.subarray(headerEnd);

  let magic = "NRRD0004";
  let type = "";
  let dimension = 0;
  let space = "";
  let sizes: number[] = [];
  let spaceDirections = "";
  let spaceOrigin = "";
  let kinds = "";
  let endian = "";
  let encoding = "";
  let dataFile = "";
  const comments: string[] = [];
  const keyValues: Record<string, string> = {};

  for (const line of parsedLines) {
    if (line.kind === "magic") {
      magic = line.raw;
    } else if (line.kind === "comment") {
      comments.push(line.raw);
    } else if (line.kind === "field" && line.key) {
      const k = line.key.toLowerCase();
      const v = line.value ?? "";
      if (k === "type") type = v;
      else if (k === "dimension") dimension = Number.parseInt(v, 10) || 0;
      else if (k === "space") space = v;
      else if (k === "sizes") {
        sizes = v
          .split(/\s+/)
          .filter(Boolean)
          .map((n) => Number.parseInt(n, 10) || 0);
      } else if (k === "space directions") spaceDirections = v;
      else if (k === "space origin") spaceOrigin = v;
      else if (k === "kinds") kinds = v;
      else if (k === "endian") endian = v;
      else if (k === "encoding") encoding = v;
      else if (k === "data file" || k === "datafile") dataFile = v;
    } else if (line.kind === "kv" && line.key) {
      keyValues[line.key] = line.value ?? "";
    }
  }

  return {
    magic,
    detachedHeader: detached,
    type,
    dimension,
    space,
    sizes,
    spaceDirections,
    spaceOrigin,
    kinds,
    endian,
    encoding,
    dataFile,
    comments,
    keyValues,
    headerByteLength: headerEnd,
    voxelByteLength: voxelPayload.byteLength,
    voxelSha256: sha256HexBytes(voxelPayload),
  };
}

export function scanNrrd(bytes: Uint8Array, profile: DicomProfile = "basic"): NrrdScanResult {
  const header = inspectNrrd(bytes);
  const findings: NrrdPhiFinding[] = [];

  for (const comment of header.comments) {
    const body = comment.slice(1).trim();
    if (!body) continue;
    findings.push({
      kind: "comment",
      key: "#",
      severity: "high",
      action: "removed",
      maskedValue: maskDicomValue(body),
      detail: "NRRD # comment header may embed clinician, patient, or workstation PHI.",
    });
  }

  if (header.dataFile && isSensitiveDataFileName(header.dataFile)) {
    findings.push({
      kind: "data-file",
      key: "data file",
      severity: "high",
      action: "replaced",
      maskedValue: maskDicomValue(header.dataFile),
      detail: "NRRD detached data file reference exposes patient/subject naming.",
    });
  }

  for (const [k, v] of Object.entries(header.keyValues)) {
    if (!v.trim() || isAlreadyCleanMarker(v)) continue;
    const kind = classifyNrrdKey(k);
    if (kind === "safe") continue;

    if (kind === "uid") {
      findings.push({
        kind: "key-value",
        key: k,
        severity: "high",
        action: "uid-remapped",
        maskedValue: maskDicomValue(v),
        detail: `NRRD UID metadata '${k}' is linkable without 2.25.* pseudonymization.`,
      });
    } else if (kind === "dob") {
      const compactDob = v.replace(/-/g, "").trim();
      const year = /^\d{8}$/.test(compactDob) ? Number(compactDob.slice(0, 4)) : undefined;
      if (profile === "retain-dates-shifted" && compactDob === "19000101") {
        continue;
      }
      if (profile === "retain-dates-shifted" && year !== undefined && 2026 - year <= 89) {
        continue;
      }
      findings.push({
        kind: "key-value",
        key: k,
        severity: "critical",
        action: profile === "retain-dates-shifted" ? "date-shifted" : "replaced",
        maskedValue: maskDicomValue(v),
        detail: `NRRD DOB field '${k}' exposes exact birth date.`,
      });
    } else if (kind === "date") {
      if (profile === "retain-dates-shifted") {
        continue;
      }
      findings.push({
        kind: "key-value",
        key: k,
        severity: "medium",
        action: "replaced",
        maskedValue: maskDicomValue(v),
        detail: `NRRD clinical date field '${k}' exceeds Safe Harbor year granularity.`,
      });
    } else {
      findings.push({
        kind: "key-value",
        key: k,
        severity: k.toLowerCase().includes("patient") ? "critical" : "high",
        action: "replaced",
        maskedValue: maskDicomValue(v),
        detail: `NRRD key:=value pair '${k}' exposes identifying header metadata.`,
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

function shiftNrrdDateValue(raw: string, shiftDays: number, isBirthDate: boolean): string {
  const clean = raw.trim();
  const compact = clean.replace(/-/g, "");
  if (!/^\d{8}$/.test(compact)) {
    return "[REDACTED]";
  }
  const shiftedCompact = shiftDicomDate(compact, shiftDays, isBirthDate, 2026, true);
  if (clean.includes("-")) {
    return `${shiftedCompact.slice(0, 4)}-${shiftedCompact.slice(4, 6)}-${shiftedCompact.slice(6, 8)}`;
  }
  return shiftedCompact;
}

export function deidentifyNrrd(
  bytes: Uint8Array,
  options: NrrdDeidentifyOptions = {},
): NrrdDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const stripComments = options.stripComments ?? true;
  const vault = createEmptyVault(profile, options.vault);

  const before = scanNrrd(bytes, profile);
  const { headerText, headerEnd, newline, detached } = findHeaderSplit(bytes);
  const parsedLines = parseHeaderLines(headerText);
  const voxelPayload = bytes.subarray(headerEnd);

  const subjectKey =
    before.header.keyValues["DICOM.PatientID"] ??
    before.header.keyValues["DICOM.StudyInstanceUID"] ??
    before.header.keyValues.PatientID ??
    "default-nrrd-subject";
  const shiftDays = vault.dateShifts[subjectKey] ?? deriveDicomShiftDays(secret, subjectKey);
  if (profile === "retain-dates-shifted") {
    vault.dateShifts[subjectKey] = shiftDays;
  }

  let remappedUids = 0;
  let clearedComments = 0;
  let redactedKeys = 0;
  const outLines: string[] = [];

  for (const line of parsedLines) {
    if (line.kind === "comment") {
      if (stripComments && line.raw.slice(1).trim()) {
        clearedComments++;
        continue;
      }
      if (!stripComments) {
        outLines.push(line.raw);
      }
      continue;
    }

    if (line.kind === "field" && line.key) {
      const kl = line.key.toLowerCase();
      if (
        (kl === "data file" || kl === "datafile") &&
        line.value &&
        isSensitiveDataFileName(line.value)
      ) {
        outLines.push(`${line.key}: clean-volume.raw`);
        redactedKeys++;
        continue;
      }
      outLines.push(line.raw);
      continue;
    }

    if (line.kind === "kv" && line.key) {
      const k = line.key;
      const v = line.value ?? "";
      const kind = classifyNrrdKey(k);
      if (kind === "safe" || isAlreadyCleanMarker(v)) {
        outLines.push(line.raw);
        continue;
      }
      if (kind === "uid") {
        const mapped = vault.uidMap[v] ?? deriveDicomUid(v, secret);
        vault.uidMap[v] = mapped;
        remappedUids++;
        outLines.push(`${k}:=${mapped}`);
        continue;
      }
      if (kind === "dob") {
        if (profile === "retain-dates-shifted") {
          const shiftedDob = shiftNrrdDateValue(v, shiftDays, true);
          outLines.push(`${k}:=${shiftedDob}`);
        } else {
          outLines.push(`${k}:=[REDACTED]`);
        }
        redactedKeys++;
        continue;
      }
      if (kind === "date") {
        if (profile === "retain-dates-shifted") {
          outLines.push(`${k}:=${shiftNrrdDateValue(v, shiftDays, false)}`);
        } else {
          outLines.push(`${k}:=[REDACTED]`);
        }
        redactedKeys++;
        continue;
      }
      const replacement = k.toLowerCase().includes("name") ? "ANONYMOUS" : "[REDACTED]";
      outLines.push(`${k}:=${replacement}`);
      redactedKeys++;
      continue;
    }

    outLines.push(line.raw);
  }

  const headerSerialized = detached
    ? `${outLines.join(newline)}${newline}`
    : `${outLines.join(newline)}${newline}${newline}`;
  const headerOutBytes = utf8Encoder.encode(headerSerialized);
  const outputBytes = new Uint8Array(headerOutBytes.byteLength + voxelPayload.byteLength);
  outputBytes.set(headerOutBytes, 0);
  outputBytes.set(voxelPayload, headerOutBytes.byteLength);

  const after = scanNrrd(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  return {
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    clearedComments,
    redactedKeys,
    findings: before.findings,
    vault: signedVault,
    voxelSha256Before: before.header.voxelSha256,
    voxelSha256After: after.header.voxelSha256,
    voxelPayloadPreserved: before.header.voxelSha256 === after.header.voxelSha256,
  };
}

export function buildSampleNrrdBytes(): Uint8Array {
  const headerLines = [
    "NRRD0004",
    "# Exported by Dr. Gregory House at Princeton-Plainsboro",
    "type: int16",
    "dimension: 3",
    "space: left-posterior-superior",
    "sizes: 4 4 2",
    "space directions: (1,0,0) (0,1,0) (0,0,1.5)",
    "kinds: domain domain domain",
    "endian: little",
    "encoding: raw",
    "space origin: (-12.5,-8.0,4.0)",
    "modality:=MR",
    "Segment0_Name:=TumorCore",
    "DICOM.PatientName:=Vance^Eleanor",
    "DICOM.PatientID:=MRN-88412",
    "DICOM.PatientBirthDate:=19320814",
    "DICOM.StudyDate:=20260514",
    "DICOM.InstitutionName:=St. Jude Imaging Center",
    "DICOM.ReferringPhysicianName:=Brooks^Emily",
    "DICOM.StudyInstanceUID:=1.2.840.113619.2.55.3.604688433.881",
    "DICOM.SeriesInstanceUID:=1.2.840.113619.2.55.3.604688433.882",
    "",
    "",
  ];
  const headerBytes = utf8Encoder.encode(headerLines.join("\n"));
  const voxelBytes = new Uint8Array(64);
  const view = new DataView(voxelBytes.buffer);
  for (let i = 0; i < 32; i++) {
    view.setInt16(i * 2, (i * 173) % 2048, true);
  }
  const out = new Uint8Array(headerBytes.byteLength + voxelBytes.byteLength);
  out.set(headerBytes, 0);
  out.set(voxelBytes, headerBytes.byteLength);
  return out;
}
