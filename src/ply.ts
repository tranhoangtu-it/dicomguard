import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

export interface PlyInspectResult {
  format: "ply";
  plyFormat: string;
  vertexCount: number;
  faceCount: number;
  meshSha256: string;
  metadataKeys: Record<string, string>;
  freeComments: string[];
}

export interface PlyPhiFinding {
  field: string;
  severity: Severity;
  action: "redacted" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface PlyScanResult {
  header: PlyInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: PlyPhiFinding[];
}

export interface PlyDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface PlyDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  redactedFields: number;
  meshPreserved: boolean;
  meshSha256: string;
  findings: PlyPhiFinding[];
}

const SAFE_VALUE_RES = [
  /^$/,
  /^\[redacted\]$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^subj-redacted$/i,
  /^19000101$/,
  /^1900-01-01$/,
  /^90\+$/i,
  /^Anonymized PLY/i,
];

interface KeySpec {
  category: "name" | "id" | "dob" | "date" | "age" | "device" | "other";
  severity: Severity;
}

const METADATA_KEYS = new Map<string, KeySpec>([
  ["patientname", { category: "name", severity: "critical" }],
  ["patient_name", { category: "name", severity: "critical" }],
  ["patientid", { category: "id", severity: "critical" }],
  ["patient_id", { category: "id", severity: "critical" }],
  ["mrn", { category: "id", severity: "critical" }],
  ["patientbirthdate", { category: "dob", severity: "critical" }],
  ["patient_dob", { category: "dob", severity: "critical" }],
  ["dob", { category: "dob", severity: "critical" }],
  ["studydate", { category: "date", severity: "medium" }],
  ["study_date", { category: "date", severity: "medium" }],
  ["patientage", { category: "age", severity: "critical" }],
  ["patient_age", { category: "age", severity: "critical" }],
  ["surgeon", { category: "name", severity: "high" }],
  ["physician", { category: "name", severity: "high" }],
  ["physicianname", { category: "name", severity: "high" }],
  ["institution", { category: "other", severity: "medium" }],
  ["institutionname", { category: "other", severity: "medium" }],
  ["hospital", { category: "other", severity: "medium" }],
  ["scanner", { category: "device", severity: "low" }],
  ["stationname", { category: "device", severity: "low" }],
]);

function toText(input: Uint8Array | string): string {
  return typeof input === "string" ? input : utf8Decoder.decode(input);
}

function isSafeValue(val: string): boolean {
  const t = val.trim();
  return SAFE_VALUE_RES.some((re) => re.test(t));
}

function maskPreview(val: string): string {
  const t = val.trim();
  if (t.length <= 4) return "****";
  return `${t.slice(0, 2)}***${t.slice(-2)}`;
}

/**
 * Checks whether ASCII text begins with a Stanford PLY (`ply` + `format ...`) mesh header.
 */
export function isPlyText(text: string): boolean {
  const lines = text.trimStart().split(/\r?\n/);
  const first = (lines[0] ?? "").trim().toLowerCase();
  const second = (lines[1] ?? "").trim().toLowerCase();
  return first === "ply" && second.startsWith("format ");
}

/**
 * Checks whether raw bytes begin with a Stanford PLY header.
 */
export function isPlyBytes(bytes: Uint8Array): boolean {
  return isPlyText(utf8Decoder.decode(bytes.subarray(0, Math.min(512, bytes.byteLength))));
}

/**
 * Inspects Stanford PLY header elements (`vertex`, `face`), clinical `comment`/`obj_info` metadata, and vertex/face geometry SHA-256.
 */
export function inspectPly(input: Uint8Array | string): PlyInspectResult {
  const text = toText(input);
  if (!isPlyText(text)) {
    throw new Error("Invalid PLY header (expected 'ply' followed by 'format ascii 1.0').");
  }
  const lines = text.split(/\r?\n/);
  const fmtLine = (lines[1] ?? "format ascii 1.0").trim().replace(/^format\s+/i, "");

  let vertexCount = 0;
  let faceCount = 0;
  let endHeaderIdx = -1;
  const metadataKeys: Record<string, string> = {};
  const freeComments: string[] = [];

  for (let i = 2; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? "").trim();
    if (trimmed === "end_header") {
      endHeaderIdx = i;
      break;
    }
    const vMatch = trimmed.match(/^element\s+vertex\s+(\d+)/i);
    if (vMatch?.[1]) vertexCount = Number.parseInt(vMatch[1], 10);
    const fMatch = trimmed.match(/^element\s+face\s+(\d+)/i);
    if (fMatch?.[1]) faceCount = Number.parseInt(fMatch[1], 10);

    const cMatch = trimmed.match(/^(?:comment|obj_info)\s+(.+)$/i);
    if (cMatch?.[1]) {
      const body = cMatch[1].trim();
      const kv = body.match(/^([A-Za-z][A-Za-z0-9_]*)\s*[:=]\s*(.+)$/);
      if (kv?.[1] && kv[2] !== undefined) {
        metadataKeys[kv[1]] = kv[2].trim();
      } else {
        freeComments.push(body);
      }
    }
  }

  const bodyStart = endHeaderIdx >= 0 ? endHeaderIdx + 1 : lines.length;
  const geomText = lines
    .slice(bodyStart)
    .map((l) => l.trim())
    .join("\n");

  return {
    format: "ply",
    plyFormat: fmtLine,
    vertexCount,
    faceCount,
    meshSha256: sha256HexBytes(utf8Encoder.encode(geomText)),
    metadataKeys,
    freeComments,
  };
}

/**
 * Audits Stanford PLY `comment` / `obj_info` metadata for clinical PHI while leaving mesh geometry untouched.
 */
export function scanPly(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): PlyScanResult {
  const header = inspectPly(input);
  const findings: PlyPhiFinding[] = [];

  for (const comment of header.freeComments) {
    if (isSafeValue(comment)) continue;
    findings.push({
      field: "HeaderComment",
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(comment),
      detail: "PLY free-text header comment/obj_info may contain patient or clinical provenance",
    });
  }

  for (const [key, val] of Object.entries(header.metadataKeys)) {
    const spec = METADATA_KEYS.get(key.toLowerCase());
    if (!spec || isSafeValue(val)) continue;
    if (spec.category === "device" && profile === "retain-device") continue;
    if (spec.category === "age") {
      const age = Number.parseFloat(val);
      if (!Number.isFinite(age) || age <= 89) continue;
    }
    findings.push({
      field: key,
      severity: spec.severity,
      action: spec.category === "dob" || spec.category === "date" ? "date-shifted" : "redacted",
      maskedValue: maskPreview(val),
      detail: `Clinical metadata key ${key} inside PLY header comments`,
    });
  }

  const pseudo = findings.map((f, idx) => ({
    tag: `0000${String(idx).padStart(4, "0")}`,
    name: f.field,
    vr: "LO",
    severity: f.severity,
    action: f.action,
    maskedValue: f.maskedValue,
    reason: f.detail,
  }));
  const { score, grade } = computeScanScore(pseudo);

  return {
    header,
    score,
    grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies Stanford PLY header comments and `obj_info` clinical metadata while preserving vertex and face mesh data bit-for-bit.
 */
export function deidentifyPly(
  input: Uint8Array | string,
  options: PlyDeidentifyOptions = {},
): PlyDeidentifyResult {
  const text = toText(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-ply-secret";
  const before = scanPly(text, profile);

  const shiftKey =
    before.header.metadataKeys.PatientID ?? before.header.metadataKeys.MRN ?? "ply-subject";
  const shiftDays = deriveDicomShiftDays(shiftKey, secret);

  const lines = text.split(/\r?\n/);
  let redactedFields = 0;

  for (let i = 2; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? "").trim();
    if (trimmed === "end_header") break;

    const cMatch = (lines[i] ?? "").match(/^(\s*(?:comment|obj_info)\s+)(.+)$/i);
    if (!cMatch?.[1] || cMatch[2] === undefined) continue;
    const prefix = cMatch[1];
    const body = cMatch[2].trim();

    const kvMatch = body.match(/^([A-Za-z][A-Za-z0-9_]*)(\s*[:=]\s*)(.+)$/);
    if (!kvMatch?.[1] || kvMatch[3] === undefined) {
      if (!isSafeValue(body)) {
        lines[i] = `${prefix}Anonymized PLY mesh (dicomguard NEMA PS3.15)`;
        redactedFields += 1;
      }
      continue;
    }

    const key = kvMatch[1];
    const sep = kvMatch[2] ?? ": ";
    const val = kvMatch[3].trim();
    const spec = METADATA_KEYS.get(key.toLowerCase());
    if (!spec || isSafeValue(val)) continue;
    if (spec.category === "device" && profile === "retain-device") continue;

    let replacement = "[REDACTED]";
    if (spec.category === "name") {
      replacement = "ANONYMOUS";
    } else if (spec.category === "id") {
      replacement = "SUBJ-REDACTED";
    } else if (spec.category === "dob" || spec.category === "date") {
      const compact = val.replace(/-/g, "");
      if (profile === "retain-dates-shifted" && /^\d{8}$/.test(compact)) {
        const shifted = shiftDicomDate(compact, shiftDays);
        replacement = val.includes("-")
          ? `${shifted.slice(0, 4)}-${shifted.slice(4, 6)}-${shifted.slice(6, 8)}`
          : shifted;
      } else {
        replacement = val.includes("-") ? "1900-01-01" : "19000101";
      }
    } else if (spec.category === "age") {
      const age = Number.parseFloat(val);
      if (!Number.isFinite(age) || age <= 89) continue;
      replacement = "90+";
    }

    lines[i] = `${prefix}${key}${sep}${replacement}`;
    redactedFields += 1;
  }

  const outputText = lines.join("\n");
  const outputBytes = utf8Encoder.encode(outputText);
  const after = scanPly(outputBytes, profile);
  const meshPreserved =
    after.header.vertexCount === before.header.vertexCount &&
    after.header.faceCount === before.header.faceCount &&
    after.header.meshSha256 === before.header.meshSha256;

  return {
    outputText,
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    redactedFields,
    meshPreserved,
    meshSha256: after.header.meshSha256,
    findings: before.findings,
  };
}

export function buildSamplePlyText(): string {
  return [
    "ply",
    "format ascii 1.0",
    "comment Cranial CT Mesh | Elena Vance | MRN-193402",
    "comment PatientName: Elena Vance",
    "comment PatientID: PLY-MRN-193402",
    "comment PatientBirthDate: 19340512",
    "comment StudyDate: 20250314",
    "comment PatientAge: 92",
    "comment Surgeon: Dr. Marcus Bell",
    "comment Institution: Nordic Craniofacial 3D Lab",
    "obj_info Scanner: SOMATOM-CT-02",
    "element vertex 3",
    "property float x",
    "property float y",
    "property float z",
    "element face 1",
    "property list uchar int vertex_indices",
    "end_header",
    "0.0 0.0 0.0",
    "1.0 0.0 0.0",
    "0.0 1.0 0.0",
    "3 0 1 2",
    "",
  ].join("\n");
}

export function buildSamplePlyBytes(): Uint8Array {
  return utf8Encoder.encode(buildSamplePlyText());
}
