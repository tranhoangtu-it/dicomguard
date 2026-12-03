import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

export interface VtkInspectResult {
  format: "vtk";
  vtkVersion: string;
  title: string;
  encoding: string;
  datasetType: string;
  pointsCount: number;
  geometrySha256: string;
  metadataKeys: Record<string, string>;
}

export interface VtkPhiFinding {
  field: string;
  severity: Severity;
  action: "redacted" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface VtkScanResult {
  header: VtkInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: VtkPhiFinding[];
}

export interface VtkDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface VtkDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  redactedFields: number;
  geometryPreserved: boolean;
  geometrySha256: string;
  findings: VtkPhiFinding[];
}

const SAFE_TITLE_RE = /^Anonymized VTK medical dataset/i;
const SAFE_VALUE_RES = [
  /^$/,
  /^\[redacted\]$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^subj-redacted$/i,
  /^19000101$/,
  /^1900-01-01$/,
  /^90\+$/i,
];

function toText(input: Uint8Array | string): string {
  return typeof input === "string" ? input : utf8Decoder.decode(input);
}

function isSafeValue(val: string): boolean {
  const trimmed = val.trim();
  return SAFE_VALUE_RES.some((re) => re.test(trimmed));
}

function maskPreview(val: string): string {
  const trimmed = val.trim();
  if (trimmed.length <= 4) return "*".repeat(trimmed.length);
  return `${trimmed.slice(0, 2)}${"*".repeat(Math.min(10, trimmed.length - 4))}${trimmed.slice(-2)}`;
}

const METADATA_KEYS = new Map<
  string,
  { category: "name" | "id" | "dob" | "date" | "age" | "device" | "facility"; severity: Severity }
>([
  ["patientname", { category: "name", severity: "critical" }],
  ["subjectname", { category: "name", severity: "critical" }],
  ["patientid", { category: "id", severity: "critical" }],
  ["subjectid", { category: "id", severity: "critical" }],
  ["mrn", { category: "id", severity: "critical" }],
  ["patientbirthdate", { category: "dob", severity: "critical" }],
  ["dob", { category: "dob", severity: "critical" }],
  ["studydate", { category: "date", severity: "high" }],
  ["acquisitiondate", { category: "date", severity: "high" }],
  ["patientage", { category: "age", severity: "high" }],
  ["physicianname", { category: "name", severity: "high" }],
  ["institutionname", { category: "facility", severity: "medium" }],
  ["stationname", { category: "device", severity: "medium" }],
]);

/**
 * Checks whether ASCII text is a VTK Legacy DataFile (`.vtk`) surface or volume mesh.
 */
export function isVtkText(text: string): boolean {
  return /^#\s*vtk\s+DataFile\s+Version\s+\d+\.\d+/i.test(text.trimStart());
}

/**
 * Checks whether raw bytes begin with a `# vtk DataFile Version` header.
 */
export function isVtkBytes(bytes: Uint8Array): boolean {
  return isVtkText(utf8Decoder.decode(bytes.subarray(0, Math.min(512, bytes.byteLength))));
}

/**
 * Extracts VTK header version, title, dataset type, vertex/point count, metadata keys, and geometry SHA-256.
 */
export function inspectVtk(input: Uint8Array | string): VtkInspectResult {
  const text = toText(input);
  if (!isVtkText(text)) {
    throw new Error("Invalid VTK Legacy header (expected '# vtk DataFile Version X.Y').");
  }
  const lines = text.split("\n");
  const verMatch = (lines[0] ?? "").match(/Version\s+([0-9.]+)/i);
  const title = (lines[1] ?? "").trim();
  const encoding = (lines[2] ?? "").trim().toUpperCase();
  const datasetMatch = text.match(/^\s*DATASET\s+([A-Z_]+)/im);
  const pointsMatch = text.match(/^\s*POINTS\s+(\d+)\s+\S+/im);

  const metadataKeys: Record<string, string> = {};
  const geometryLines: string[] = [];

  for (let i = 3; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const metaMatch = line.match(/^\s*(?:#\s*)?([A-Za-z][A-Za-z0-9_]*)\s*[:=]\s*(.+)$/);
    if (metaMatch?.[1] && metaMatch[2]) {
      const canonical = metaMatch[1].trim();
      if (METADATA_KEYS.has(canonical.toLowerCase())) {
        metadataKeys[canonical] = metaMatch[2].trim();
        continue;
      }
    }
    geometryLines.push(line.trimEnd());
  }

  return {
    format: "vtk",
    vtkVersion: verMatch?.[1] ?? "4.2",
    title,
    encoding: encoding || "ASCII",
    datasetType: datasetMatch?.[1]?.toUpperCase() ?? "POLYDATA",
    pointsCount: pointsMatch?.[1] ? Number.parseInt(pointsMatch[1], 10) : 0,
    geometrySha256: sha256HexBytes(utf8Encoder.encode(geometryLines.join("\n"))),
    metadataKeys,
  };
}

/**
 * Audits a VTK Legacy file for PHI in its 256-byte line-2 title banner and comment/FieldData metadata.
 */
export function scanVtk(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): VtkScanResult {
  const header = inspectVtk(input);
  const findings: VtkPhiFinding[] = [];

  if (header.title && !SAFE_TITLE_RE.test(header.title)) {
    findings.push({
      field: "HeaderTitleLine2",
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.title),
      detail: "VTK line-2 free-text title header may contain patient/institution PHI",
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
      detail: `Clinical metadata key ${key} inside VTK comments/FieldData`,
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
 * De-identifies VTK Legacy title banner and clinical metadata lines while preserving DATASET geometry bit-for-bit.
 */
export function deidentifyVtk(
  input: Uint8Array | string,
  options: VtkDeidentifyOptions = {},
): VtkDeidentifyResult {
  const text = toText(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-vtk-secret";
  const before = scanVtk(text, profile);

  const shiftKey =
    before.header.metadataKeys.PatientID ?? before.header.metadataKeys.MRN ?? "vtk-subject";
  const shiftDays = deriveDicomShiftDays(shiftKey, secret);

  const lines = text.split("\n");
  let redactedFields = 0;

  if (lines.length >= 2 && lines[1] !== undefined && !SAFE_TITLE_RE.test(lines[1].trim())) {
    lines[1] = "Anonymized VTK medical dataset (dicomguard NEMA PS3.15)";
    redactedFields += 1;
  }

  for (let i = 3; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const metaMatch = line.match(/^(\s*(?:#\s*)?)([A-Za-z][A-Za-z0-9_]*)(\s*[:=]\s*)(.+)$/);
    if (!metaMatch?.[2] || metaMatch[4] === undefined) continue;
    const prefix = metaMatch[1] ?? "";
    const key = metaMatch[2];
    const sep = metaMatch[3] ?? ": ";
    const val = metaMatch[4].trim();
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
  const after = scanVtk(outputBytes, profile);

  const geometryPreserved =
    before.header.datasetType === after.header.datasetType &&
    before.header.pointsCount === after.header.pointsCount &&
    before.header.geometrySha256 === after.header.geometrySha256;

  return {
    outputText,
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    redactedFields,
    geometryPreserved,
    geometrySha256: after.header.geometrySha256,
    findings: before.findings,
  };
}

export function buildSampleVtkText(): string {
  return [
    "# vtk DataFile Version 4.2",
    "Patient: Elena Vance | MRN-193402 | DOB: 1934-05-12 | Nordic Cardiac CT Aorta Surface",
    "ASCII",
    "# PatientName: Elena Vance",
    "# PatientID: VTK-MRN-193402",
    "# PatientBirthDate: 19340512",
    "# StudyDate: 20250314",
    "# PatientAge: 92",
    "# PhysicianName: Dr. Marcus Bell",
    "# InstitutionName: Nordic Precision Radiology",
    "# StationName: CT-SCANNER-04",
    "DATASET POLYDATA",
    "POINTS 4 float",
    "0.0 0.0 0.0",
    "1.0 0.0 0.0",
    "1.0 1.0 0.0",
    "0.0 1.0 0.0",
    "POLYGONS 1 5",
    "4 0 1 2 3",
    "",
  ].join("\n");
}

export function buildSampleVtkBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleVtkText());
}
