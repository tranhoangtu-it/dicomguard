import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

export interface StlInspectResult {
  format: "stl";
  encoding: "ASCII" | "BINARY";
  solidName: string;
  headerBanner: string;
  triangleCount: number;
  meshSha256: string;
  metadataKeys: Record<string, string>;
}

export interface StlPhiFinding {
  field: string;
  severity: Severity;
  action: "redacted" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface StlScanResult {
  header: StlInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: StlPhiFinding[];
}

export interface StlDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface StlDeidentifyResult {
  outputBytes: Uint8Array;
  outputText?: string;
  encoding: "ASCII" | "BINARY";
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  redactedFields: number;
  meshPreserved: boolean;
  meshSha256: string;
  findings: StlPhiFinding[];
}

const SAFE_BANNER_RE = /^Anonymized STL medical mesh/i;
const SAFE_SOLID_RE = /^dicomguard_anonymized_mesh$/i;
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

function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? utf8Encoder.encode(input) : input;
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

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) |
      ((bytes[offset + 1] ?? 0) << 8) |
      ((bytes[offset + 2] ?? 0) << 16) |
      ((bytes[offset + 3] ?? 0) << 24)) >>>
    0
  );
}

function parseAsciiStlText(text: string): {
  solidName: string;
  triangleCount: number;
  metadataKeys: Record<string, string>;
  geometryBody: string;
} {
  const lines = text.split(/\r?\n/);
  const solidMatch = (lines[0] ?? "").trim().match(/^solid(?:\s+(.*))?$/i);
  const solidName = (solidMatch?.[1] ?? "").trim();
  const metadataKeys: Record<string, string> = {};
  const geomLines: string[] = [];
  let triangleCount = 0;

  for (let i = 1; i < lines.length; i += 1) {
    const raw = lines[i] ?? "";
    const trimmed = raw.trim();
    if (/^endsolid\b/i.test(trimmed)) continue;
    if (/^[#;]/.test(trimmed)) {
      const m = trimmed.match(/^[#;]\s*([A-Za-z][A-Za-z0-9_]*)\s*[:=]\s*(.+)$/);
      if (m?.[1] && m[2] !== undefined) {
        metadataKeys[m[1]] = m[2].trim();
      }
      continue;
    }
    if (/^facet\s+normal\b/i.test(trimmed)) {
      triangleCount += 1;
    }
    geomLines.push(trimmed);
  }

  return {
    solidName,
    triangleCount,
    metadataKeys,
    geometryBody: geomLines.join("\n"),
  };
}

/**
 * Checks whether ASCII text represents an ASCII STL (`solid ... facet normal ...`) 3D surgical/anatomical mesh.
 */
export function isAsciiStlText(text: string): boolean {
  const trimmed = text.trimStart();
  return /^solid(?:\s|$)/i.test(trimmed) && /\bfacet\s+normal\b/i.test(trimmed);
}

/**
 * Checks whether raw bytes represent either an ASCII STL or a valid binary STL (80-byte header + uint32 count + 50*N bytes).
 */
export function isStlBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 15) return false;
  const head = utf8Decoder.decode(bytes.subarray(0, Math.min(1024, bytes.byteLength)));
  if (isAsciiStlText(head)) return true;
  if (bytes.byteLength >= 84) {
    const triCount = readUint32LE(bytes, 80);
    if (84 + triCount * 50 === bytes.byteLength) return true;
  }
  return false;
}

/**
 * Extracts STL encoding (`ASCII` or `BINARY`), solid/header banner, triangle count, metadata comments, and geometry SHA-256.
 */
export function inspectStl(input: Uint8Array | string): StlInspectResult {
  const bytes = toBytes(input);
  const fullText = typeof input === "string" ? input : utf8Decoder.decode(bytes);
  if (isAsciiStlText(fullText)) {
    const parsed = parseAsciiStlText(fullText);
    return {
      format: "stl",
      encoding: "ASCII",
      solidName: parsed.solidName,
      headerBanner: parsed.solidName,
      triangleCount: parsed.triangleCount,
      meshSha256: sha256HexBytes(utf8Encoder.encode(parsed.geometryBody)),
      metadataKeys: parsed.metadataKeys,
    };
  }

  if (bytes.byteLength >= 84) {
    const triCount = readUint32LE(bytes, 80);
    if (84 + triCount * 50 === bytes.byteLength) {
      const bannerRaw = utf8Decoder.decode(bytes.subarray(0, 80)).replace(/\0+$/g, "").trim();
      const metadataKeys: Record<string, string> = {};
      for (const seg of bannerRaw.split("|")) {
        const m = seg.trim().match(/^([A-Za-z][A-Za-z0-9_]*)\s*[:=]\s*(.+)$/);
        if (m?.[1] && m[2] !== undefined) {
          metadataKeys[m[1]] = m[2].trim();
        }
      }
      return {
        format: "stl",
        encoding: "BINARY",
        solidName: bannerRaw,
        headerBanner: bannerRaw,
        triangleCount: triCount,
        meshSha256: sha256HexBytes(bytes.subarray(80)),
        metadataKeys,
      };
    }
  }

  throw new Error(
    "Invalid STL file: expected ASCII 'solid ... facet normal' or Binary STL (84 + 50*N bytes).",
  );
}

/**
 * Audits an ASCII or Binary STL 3D surgical mesh for PHI in its header banner or clinical comments.
 */
export function scanStl(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): StlScanResult {
  const header = inspectStl(input);
  const findings: StlPhiFinding[] = [];

  const isBannerSafe =
    header.encoding === "ASCII"
      ? !header.headerBanner || SAFE_SOLID_RE.test(header.headerBanner)
      : !header.headerBanner || SAFE_BANNER_RE.test(header.headerBanner);

  if (!isBannerSafe) {
    findings.push({
      field: header.encoding === "ASCII" ? "SolidBannerLine1" : "BinaryHeader80",
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.headerBanner),
      detail: `STL ${header.encoding} header banner may contain patient, MRN, or institution identifiers`,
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
      detail: `Clinical metadata key ${key} inside STL header/comments`,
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
 * De-identifies an ASCII or Binary STL surgical mesh while preserving 3D triangle geometry bit-for-bit.
 */
export function deidentifyStl(
  input: Uint8Array | string,
  options: StlDeidentifyOptions = {},
): StlDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-stl-secret";
  const bytes = toBytes(input);
  const before = scanStl(bytes, profile);

  if (before.header.encoding === "BINARY") {
    const out = new Uint8Array(bytes.byteLength);
    out.set(bytes);
    out.fill(0, 0, 80);
    const cleanBanner = utf8Encoder.encode("Anonymized STL medical mesh (dicomguard NEMA PS3.15)");
    out.set(cleanBanner.subarray(0, 80), 0);

    const after = scanStl(out, profile);
    const meshPreserved =
      after.header.triangleCount === before.header.triangleCount &&
      after.header.meshSha256 === before.header.meshSha256;

    return {
      outputBytes: out,
      encoding: "BINARY",
      fileSize: out.byteLength,
      scoreBefore: before.score,
      scoreAfter: after.score,
      gradeAfter: after.grade,
      redactedFields: before.findings.length > 0 ? 1 : 0,
      meshPreserved,
      meshSha256: after.header.meshSha256,
      findings: before.findings,
    };
  }

  const text = typeof input === "string" ? input : utf8Decoder.decode(bytes);
  const shiftKey =
    before.header.metadataKeys.PatientID ?? before.header.metadataKeys.MRN ?? "stl-subject";
  const shiftDays = deriveDicomShiftDays(shiftKey, secret);
  const lines = text.split(/\r?\n/);
  let redactedFields = 0;

  if (
    lines[0] !== undefined &&
    /^solid\b/i.test(lines[0].trim()) &&
    !SAFE_SOLID_RE.test(before.header.solidName)
  ) {
    lines[0] = "solid dicomguard_anonymized_mesh";
    redactedFields += 1;
  }

  for (let i = 1; i < lines.length; i += 1) {
    const raw = lines[i] ?? "";
    const trimmed = raw.trim();
    if (/^endsolid\b/i.test(trimmed)) {
      if (!SAFE_SOLID_RE.test(trimmed.replace(/^endsolid\s*/i, "").trim())) {
        lines[i] = "endsolid dicomguard_anonymized_mesh";
      }
      continue;
    }

    const metaMatch = raw.match(/^(\s*[#;]\s*)([A-Za-z][A-Za-z0-9_]*)(\s*[:=]\s*)(.+)$/);
    if (!metaMatch?.[2] || metaMatch[4] === undefined) continue;
    const prefix = metaMatch[1] ?? "; ";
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
  const after = scanStl(outputBytes, profile);
  const meshPreserved =
    after.header.triangleCount === before.header.triangleCount &&
    after.header.meshSha256 === before.header.meshSha256;

  return {
    outputBytes,
    outputText,
    encoding: "ASCII",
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

export function buildSampleStlText(): string {
  return [
    "solid Patient_Elena_Vance_MRN-193402_CranialImplant",
    "; PatientName: Elena Vance",
    "; PatientID: STL-MRN-193402",
    "; PatientBirthDate: 19340512",
    "; StudyDate: 20250314",
    "; PatientAge: 92",
    "; Surgeon: Dr. Marcus Bell",
    "; Institution: Nordic Craniofacial 3D Lab",
    "; Scanner: SOMATOM-CT-02",
    "facet normal 0.0 0.0 1.0",
    "  outer loop",
    "    vertex 0.0 0.0 0.0",
    "    vertex 1.0 0.0 0.0",
    "    vertex 0.0 1.0 0.0",
    "  endloop",
    "endfacet",
    "endsolid Patient_Elena_Vance_MRN-193402_CranialImplant",
    "",
  ].join("\n");
}

export function buildSampleStlBytes(encoding: "ascii" | "binary" = "ascii"): Uint8Array {
  if (encoding === "ascii") {
    return utf8Encoder.encode(buildSampleStlText());
  }
  const buf = new Uint8Array(84 + 50);
  const header = utf8Encoder.encode("PatientName: Elena Vance | MRN: STL-193402 | Nordic 3D Lab");
  buf.set(header.subarray(0, 80), 0);
  // 1 triangle (uint32 LE = 1)
  buf[80] = 1;
  // Deterministic non-zero normal/vertex floats
  const view = new DataView(buf.buffer);
  view.setFloat32(84 + 8, 1.0, true);
  view.setFloat32(84 + 24, 1.0, true);
  view.setFloat32(84 + 40, 1.0, true);
  return buf;
}
