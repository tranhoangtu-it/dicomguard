import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

export interface ObjInspectResult {
  format: "obj";
  vertexCount: number;
  normalCount: number;
  faceCount: number;
  meshSha256: string;
  metadataKeys: Record<string, string>;
  objectNames: string[];
  freeComments: string[];
}

export interface ObjPhiFinding {
  field: string;
  severity: Severity;
  action: "redacted" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface ObjScanResult {
  header: ObjInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: ObjPhiFinding[];
}

export interface ObjDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface ObjDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  redactedFields: number;
  meshPreserved: boolean;
  meshSha256: string;
  findings: ObjPhiFinding[];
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
  /^Anonymized OBJ/i,
  /^Cranium_Mesh_Redacted$/i,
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

function isGeometryRecord(trimmed: string): boolean {
  return /^(?:v|vn|vt|vp|f|l|p)\s+/i.test(trimmed);
}

function scrubLocalPath(raw: string): string {
  if (/^\/redacted\//i.test(raw.trim())) return raw;
  return "/redacted/mesh.mtl";
}

/**
 * Checks whether ASCII text is a Wavefront OBJ 3D surface mesh containing vertices and faces.
 */
export function isObjText(text: string): boolean {
  const trimmed = text.trimStart();
  if (!trimmed || trimmed.startsWith("<") || trimmed.startsWith("{") || /^ply\b/i.test(trimmed)) {
    return false;
  }
  const hasVertex = /(?:^|\n)\s*v\s+[-+]?\d+(?:\.\d+)?\s+[-+]?\d+(?:\.\d+)?\s+[-+]?\d+/i.test(
    trimmed,
  );
  const hasFace = /(?:^|\n)\s*f\s+\d+/i.test(trimmed);
  return hasVertex && hasFace;
}

/**
 * Checks whether raw bytes represent a Wavefront OBJ 3D surface mesh.
 */
export function isObjBytes(bytes: Uint8Array): boolean {
  if (bytes.length < 10) return false;
  return isObjText(utf8Decoder.decode(bytes.subarray(0, Math.min(bytes.length, 4096))));
}

/**
 * Inspects Wavefront OBJ vertex/normal/face counts, header comments, object names, and geometry SHA-256.
 */
export function inspectObjBytes(input: Uint8Array | string): ObjInspectResult {
  const text = toText(input);
  if (!isObjText(text)) {
    throw new Error(
      "Invalid Wavefront OBJ file (expected vertex 'v ...' and face 'f ...' records).",
    );
  }

  const lines = text.split(/\r?\n/);
  const metadataKeys: Record<string, string> = {};
  const objectNames: string[] = [];
  const freeComments: string[] = [];
  const geometryLines: string[] = [];
  let vertexCount = 0;
  let normalCount = 0;
  let faceCount = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed.startsWith("#")) {
      const body = trimmed.replace(/^#+\s*/, "");
      if (!body) continue;
      const kv = body.match(/^([A-Za-z][A-Za-z0-9_ ]{1,36})\s*:\s*(.+)$/);
      if (kv?.[1] && kv[2]) {
        metadataKeys[kv[1].trim()] = kv[2].trim();
      } else {
        freeComments.push(body);
      }
      continue;
    }

    if (/^(?:o|g)\s+/i.test(trimmed)) {
      const label = trimmed.replace(/^(?:o|g)\s+/i, "").trim();
      if (label) objectNames.push(label);
      continue;
    }

    if (/^mtllib\s+/i.test(trimmed)) {
      const matPath = trimmed.replace(/^mtllib\s+/i, "").trim();
      if (matPath) metadataKeys.mtllib = matPath;
      continue;
    }

    if (isGeometryRecord(trimmed)) {
      if (/^v\s+/i.test(trimmed)) vertexCount++;
      else if (/^vn\s+/i.test(trimmed)) normalCount++;
      else if (/^f\s+/i.test(trimmed)) faceCount++;
      geometryLines.push(trimmed);
    }
  }

  const meshSha256 = sha256HexBytes(utf8Encoder.encode(geometryLines.join("\n")));
  return {
    format: "obj",
    vertexCount,
    normalCount,
    faceCount,
    meshSha256,
    metadataKeys,
    objectNames,
    freeComments,
  };
}

/**
 * Audits Wavefront OBJ comments, object/group labels, and material library paths for PHI.
 */
export function scanObjBytes(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): ObjScanResult {
  const header = inspectObjBytes(input);
  const findings: ObjPhiFinding[] = [];

  for (const note of header.freeComments) {
    if (!isSafeValue(note)) {
      findings.push({
        field: "HeaderComment",
        severity: "high",
        action: "redacted",
        maskedValue: maskPreview(note),
        detail: "OBJ free-text '#' header comment may contain patient or case provenance",
      });
    }
  }

  for (const label of header.objectNames) {
    if (!isSafeValue(label)) {
      findings.push({
        field: "ObjectName",
        severity: "high",
        action: "redacted",
        maskedValue: maskPreview(label),
        detail: "Wavefront OBJ 'o'/'g' group name may expose patient identity or MRN",
      });
    }
  }

  for (const [key, val] of Object.entries(header.metadataKeys)) {
    if (isSafeValue(val)) continue;
    if (key === "mtllib") {
      if (/(?:[A-Za-z]:\\|\/(?:Users|home|var|data)\/|MRN|Patient)/i.test(val)) {
        findings.push({
          field: "mtllib",
          severity: "medium",
          action: "redacted",
          maskedValue: maskPreview(val),
          detail: "Wavefront OBJ mtllib references workstation path or patient identifier",
        });
      }
      continue;
    }
    const spec = METADATA_KEYS.get(key.toLowerCase());
    if (!spec) {
      findings.push({
        field: key,
        severity: "medium",
        action: "redacted",
        maskedValue: maskPreview(val),
        detail: `Unclassified OBJ comment metadata key ${key}`,
      });
      continue;
    }
    if (profile === "retain-device" && spec.category === "device") continue;
    findings.push({
      field: key,
      severity: spec.severity,
      action:
        profile === "retain-dates-shifted" && (spec.category === "date" || spec.category === "dob")
          ? "date-shifted"
          : "redacted",
      maskedValue: maskPreview(val),
      detail: `Clinical metadata key ${key} inside OBJ header comments`,
    });
  }

  const mapped = findings.map((f) => ({
    tag: f.field,
    name: f.field,
    severity: f.severity,
    value: f.maskedValue,
    reason: f.detail,
  }));
  const score = computeScanScore(mapped);
  return {
    header,
    score: score.score,
    grade: score.grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies Wavefront OBJ comments, object/group names, and workstation mtllib paths while preserving geometry bit-for-bit.
 */
export function deidentifyObjBytes(
  input: Uint8Array | string,
  options: ObjDeidentifyOptions = {},
): ObjDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-obj-secret";
  const before = scanObjBytes(input, profile);
  const text = toText(input);
  const subjectSeed =
    before.header.metadataKeys.PatientID ?? before.header.metadataKeys.MRN ?? "obj-subject";
  const shiftDays = deriveDicomShiftDays(subjectSeed, secret);

  const lines = text.split(/\r?\n/);
  let redactedFields = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();
    if (!trimmed || isGeometryRecord(trimmed)) continue;

    if (trimmed.startsWith("#")) {
      const body = trimmed.replace(/^#+\s*/, "");
      if (!body || isSafeValue(body)) continue;

      const kv = body.match(/^([A-Za-z][A-Za-z0-9_ ]{1,36})\s*:\s*(.+)$/);
      if (!kv?.[1] || !kv[2]) {
        lines[i] = "# Anonymized OBJ mesh (dicomguard NEMA PS3.15)";
        redactedFields++;
        continue;
      }

      const key = kv[1].trim();
      const val = kv[2].trim();
      if (isSafeValue(val)) continue;

      const spec = METADATA_KEYS.get(key.toLowerCase());
      if (spec && profile === "retain-device" && spec.category === "device") continue;

      if (spec?.category === "age") {
        const ageNum = Number.parseFloat(val);
        lines[i] =
          Number.isFinite(ageNum) && ageNum > 89 ? `# ${key}: 90+` : `# ${key}: [REDACTED]`;
        redactedFields++;
        continue;
      }

      if (spec?.category === "dob" || spec?.category === "date") {
        if (profile === "retain-dates-shifted") {
          const compact = val.replace(/-/g, "");
          const shifted = /^\d{8}$/.test(compact)
            ? shiftDicomDate(compact, shiftDays)
            : "[REDACTED]";
          lines[i] = `# ${key}: ${shifted}`;
        } else {
          lines[i] = `# ${key}: 19000101`;
        }
        redactedFields++;
        continue;
      }

      lines[i] = `# ${key}: [REDACTED]`;
      redactedFields++;
      continue;
    }

    const objMatch = trimmed.match(/^(o|g)\s+(.+)$/i);
    if (objMatch?.[1] && objMatch[2] && !isSafeValue(objMatch[2])) {
      lines[i] = `${objMatch[1]} Cranium_Mesh_Redacted`;
      redactedFields++;
      continue;
    }

    const mtlMatch = trimmed.match(/^(mtllib)\s+(.+)$/i);
    if (
      mtlMatch?.[1] &&
      mtlMatch[2] &&
      /(?:[A-Za-z]:\\|\/(?:Users|home|var|data)\/|MRN|Patient)/i.test(mtlMatch[2])
    ) {
      lines[i] = `${mtlMatch[1]} ${scrubLocalPath(mtlMatch[2])}`;
      redactedFields++;
    }
  }

  const outputText = lines.join("\n");
  const outputBytes = utf8Encoder.encode(outputText);
  const after = scanObjBytes(outputBytes, profile);

  return {
    outputText,
    outputBytes,
    fileSize: outputBytes.length,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    redactedFields,
    meshPreserved: after.header.meshSha256 === before.header.meshSha256,
    meshSha256: after.header.meshSha256,
    findings: before.findings,
  };
}

/**
 * Generates a realistic synthetic Wavefront OBJ cranial implant mesh with clinical PHI comments and geometry records.
 */
export function buildSampleObjText(): string {
  return [
    "# Wavefront OBJ Craniofacial Surgical Planning Mesh",
    "# PatientName: Elena Vance",
    "# PatientID: OBJ-MRN-193402",
    "# PatientBirthDate: 19330514",
    "# StudyDate: 20250412",
    "# PatientAge: 92",
    "# Surgeon: Dr. Marcus Bell",
    "# Institution: Nordic Cranial Reconstruction Center",
    "# Scanner: Siemens SOMATOM Force",
    "mtllib C:\\Users\\mbell\\Cases\\Elena_Vance_Cranium.mtl",
    "o Patient_Elena_Vance_Cranium",
    "v 0.0000 0.0000 0.0000",
    "v 12.5000 0.0000 0.0000",
    "v 0.0000 12.5000 0.0000",
    "v 0.0000 0.0000 10.0000",
    "vn 0.0000 0.0000 1.0000",
    "f 1//1 2//1 3//1",
    "f 1//1 2//1 4//1",
    "",
  ].join("\n");
}

export function buildSampleObjBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleObjText());
}
