import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

const TRK_HEADER_SIZE = 1000;
const RESERVED_OFFSET = 504;
const RESERVED_LENGTH = 444;
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

export interface TrkInspectResult {
  format: "trk";
  idString: string;
  dim: [number, number, number];
  voxelSize: [number, number, number];
  nCount: number;
  version: number;
  hdrSize: number;
  payloadSize: number;
  streamlineSha256: string;
  metadataKeys: Record<string, string>;
  freeComments: string[];
}

export interface TrkPhiFinding {
  field: string;
  severity: Severity;
  action: "redacted" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface TrkScanResult {
  header: TrkInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: TrkPhiFinding[];
}

export interface TrkDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface TrkDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  redactedFields: number;
  streamlinesPreserved: boolean;
  streamlineSha256: string;
  findings: TrkPhiFinding[];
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
  /^Anonymized TRK/i,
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
  ["physician", { category: "name", severity: "high" }],
  ["operator", { category: "name", severity: "high" }],
  ["institution", { category: "other", severity: "medium" }],
  ["hospital", { category: "other", severity: "medium" }],
  ["scanner", { category: "device", severity: "low" }],
  ["stationname", { category: "device", severity: "low" }],
  ["sourcefile", { category: "other", severity: "medium" }],
]);

function isSafeValue(val: string): boolean {
  const t = val.trim();
  return SAFE_VALUE_RES.some((re) => re.test(t));
}

function maskPreview(val: string): string {
  const t = val.trim();
  if (t.length <= 4) return "****";
  return `${t.slice(0, 2)}***${t.slice(-2)}`;
}

function readZeroTerminatedAscii(bytes: Uint8Array): string {
  const zeroIdx = bytes.indexOf(0);
  const slice = zeroIdx >= 0 ? bytes.subarray(0, zeroIdx) : bytes;
  return utf8Decoder.decode(slice);
}

/**
 * Checks whether raw bytes begin with a 1000-byte TrackVis (.trk) binary header ("TRACK\0" + hdr_size=1000).
 */
export function isTrkBytes(bytes: Uint8Array): boolean {
  if (bytes.length < TRK_HEADER_SIZE) return false;
  const sig = utf8Decoder.decode(bytes.subarray(0, 5));
  if (sig !== "TRACK" || bytes[5] !== 0) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const hdrSize = view.getInt32(996, true);
  return hdrSize === TRK_HEADER_SIZE;
}

/**
 * Inspects a TrackVis (.trk) 1000-byte binary header, voxel geometry, streamline SHA-256, and reserved provenance block.
 */
export function inspectTrkBytes(bytes: Uint8Array): TrkInspectResult {
  if (!isTrkBytes(bytes)) {
    throw new Error(
      "Invalid TrackVis .trk binary (expected 1000-byte header with 'TRACK\\0' and hdr_size=1000).",
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const dim: [number, number, number] = [
    view.getUint16(6, true),
    view.getUint16(8, true),
    view.getUint16(10, true),
  ];
  const voxelSize: [number, number, number] = [
    Number(view.getFloat32(12, true).toFixed(4)),
    Number(view.getFloat32(16, true).toFixed(4)),
    Number(view.getFloat32(20, true).toFixed(4)),
  ];
  const nCount = view.getInt32(988, true);
  const version = view.getInt32(992, true);
  const hdrSize = view.getInt32(996, true);

  const reservedText = readZeroTerminatedAscii(
    bytes.subarray(RESERVED_OFFSET, RESERVED_OFFSET + RESERVED_LENGTH),
  );
  const metadataKeys: Record<string, string> = {};
  const freeComments: string[] = [];

  for (const rawLine of reservedText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const kv = line.match(/^([A-Za-z][A-Za-z0-9_ ]{1,36})\s*[:=]\s*(.+)$/);
    if (kv?.[1] && kv[2]) {
      metadataKeys[kv[1].trim()] = kv[2].trim();
    } else {
      freeComments.push(line);
    }
  }

  const streamlines = bytes.subarray(TRK_HEADER_SIZE);
  return {
    format: "trk",
    idString: "TRACK",
    dim,
    voxelSize,
    nCount,
    version,
    hdrSize,
    payloadSize: streamlines.length,
    streamlineSha256: sha256HexBytes(streamlines),
    metadataKeys,
    freeComments,
  };
}

/**
 * Audits TrackVis (.trk) binary header reserved provenance fields for clinical PHI while leaving streamlines untouched.
 */
export function scanTrkBytes(bytes: Uint8Array, profile: DicomProfile = "basic"): TrkScanResult {
  const header = inspectTrkBytes(bytes);
  const findings: TrkPhiFinding[] = [];

  for (const note of header.freeComments) {
    if (!isSafeValue(note)) {
      findings.push({
        field: "ReservedComment",
        severity: "high",
        action: "redacted",
        maskedValue: maskPreview(note),
        detail: "TrackVis reserved header text contains unredacted provenance note",
      });
    }
  }

  for (const [key, val] of Object.entries(header.metadataKeys)) {
    if (isSafeValue(val)) continue;
    const spec = METADATA_KEYS.get(key.toLowerCase());
    if (!spec) {
      findings.push({
        field: key,
        severity: "medium",
        action: "redacted",
        maskedValue: maskPreview(val),
        detail: `Clinical metadata key ${key} in TrackVis reserved header`,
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
      detail: `Clinical metadata key ${key} in TrackVis reserved header`,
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
 * De-identifies PHI in TrackVis (.trk) 1000-byte binary headers while preserving vox_to_ras geometry and trailing fiber streamlines bit-for-bit.
 */
export function deidentifyTrkBytes(
  bytes: Uint8Array,
  options: TrkDeidentifyOptions = {},
): TrkDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-trk-secret";
  const before = scanTrkBytes(bytes, profile);
  const subjectSeed =
    before.header.metadataKeys.PatientID ?? before.header.metadataKeys.MRN ?? "trk-subject";
  const shiftDays = deriveDicomShiftDays(subjectSeed, secret);

  const reservedText = readZeroTerminatedAscii(
    bytes.subarray(RESERVED_OFFSET, RESERVED_OFFSET + RESERVED_LENGTH),
  );
  const lines = reservedText.split(/\r?\n/);
  let redactedFields = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = (lines[i] ?? "").trim();
    if (!rawLine || isSafeValue(rawLine)) continue;

    const kv = rawLine.match(/^([A-Za-z][A-Za-z0-9_ ]{1,36})\s*[:=]\s*(.+)$/);
    if (!kv?.[1] || !kv[2]) {
      lines[i] = "Anonymized TRK header (dicomguard NEMA PS3.15)";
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
      lines[i] = Number.isFinite(ageNum) && ageNum > 89 ? `${key}: 90+` : `${key}: [REDACTED]`;
      redactedFields++;
      continue;
    }

    if (spec?.category === "dob" || spec?.category === "date") {
      if (profile === "retain-dates-shifted") {
        const compact = val.replace(/-/g, "");
        const shifted = /^\d{8}$/.test(compact) ? shiftDicomDate(compact, shiftDays) : "[REDACTED]";
        lines[i] = `${key}: ${shifted}`;
      } else {
        lines[i] = `${key}: 19000101`;
      }
      redactedFields++;
      continue;
    }

    lines[i] = `${key}: [REDACTED]`;
    redactedFields++;
  }

  const out = new Uint8Array(bytes);
  out.fill(0, RESERVED_OFFSET, RESERVED_OFFSET + RESERVED_LENGTH);
  const nextReserved = utf8Encoder.encode(lines.filter(Boolean).join("\n"));
  out.set(nextReserved.subarray(0, RESERVED_LENGTH - 1), RESERVED_OFFSET);

  const after = scanTrkBytes(out, profile);
  return {
    outputBytes: out,
    fileSize: out.length,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    redactedFields,
    streamlinesPreserved: after.header.streamlineSha256 === before.header.streamlineSha256,
    streamlineSha256: after.header.streamlineSha256,
    findings: before.findings,
  };
}

/**
 * Generates a synthetic TrackVis (.trk) binary tractography file with clinical PHI in the reserved header + float32 streamline fibers.
 */
export function buildSampleTrkBytes(): Uint8Array {
  const numPoints = 3;
  const fiberBytes = 4 + numPoints * 12; // int32 n_pts + 3 * (x,y,z) float32
  const buf = new Uint8Array(TRK_HEADER_SIZE + fiberBytes);
  const view = new DataView(buf.buffer);

  buf.set(utf8Encoder.encode("TRACK\0"), 0);
  view.setUint16(6, 128, true);
  view.setUint16(8, 128, true);
  view.setUint16(10, 64, true);
  view.setFloat32(12, 2.0, true);
  view.setFloat32(16, 2.0, true);
  view.setFloat32(20, 2.0, true);
  view.setInt32(988, 1, true); // n_count = 1 streamline
  view.setInt32(992, 2, true); // TrackVis v2
  view.setInt32(996, TRK_HEADER_SIZE, true);

  const metaText = [
    "PatientName: Elena Vance",
    "PatientID: TRK-MRN-193402",
    "PatientBirthDate: 19330514",
    "StudyDate: 20250412",
    "PatientAge: 92",
    "Physician: Dr. Marcus Bell",
    "Institution: Nordic DTI Tractography Core",
    "Scanner: Siemens MAGNETOM Prisma",
    "SourceFile: C:\\Users\\mbell\\DTI\\Elena_Vance.nii.gz",
  ].join("\n");
  buf.set(utf8Encoder.encode(metaText).subarray(0, RESERVED_LENGTH - 1), RESERVED_OFFSET);
  buf.set(utf8Encoder.encode("LPS\0"), 948);

  // One 3-point corticospinal tract streamline
  view.setInt32(TRK_HEADER_SIZE, numPoints, true);
  const coords = [10.5, 20.0, 5.0, 12.0, 21.5, 8.0, 14.0, 23.0, 12.0];
  for (let i = 0; i < coords.length; i++) {
    view.setFloat32(TRK_HEADER_SIZE + 4 + i * 4, coords[i] ?? 0, true);
  }
  return buf;
}
