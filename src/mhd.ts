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

export interface MetaImageHeaderInspectResult {
  objectType: string;
  nDims: number;
  dimSize: number[];
  elementSpacing: string;
  offset: string;
  transformMatrix: string;
  elementType: string;
  elementDataFile: string;
  detachedHeader: boolean;
  comments: string[];
  keyValues: Record<string, string>;
  headerByteLength: number;
  voxelByteLength: number;
  voxelSha256: string;
}

export interface MetaImagePhiFinding {
  kind: "comment" | "key-value" | "data-file";
  key: string;
  severity: Severity;
  action: "removed" | "replaced" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface MetaImageScanResult {
  header: MetaImageHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: MetaImagePhiFinding[];
}

export interface MetaImageDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  stripComments?: boolean;
}

export interface MetaImageDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  clearedComments: number;
  redactedKeys: number;
  findings: MetaImagePhiFinding[];
  vault: UidVaultData;
  voxelSha256Before: string;
  voxelSha256After: string;
  voxelPayloadPreserved: boolean;
}

const latinDecoder = new TextDecoder("latin1");
const utf8Encoder = new TextEncoder();

const GEOMETRY_SAFE_KEYS = new Set([
  "objecttype",
  "ndims",
  "binarydata",
  "binarydatabyteordermsb",
  "compresseddata",
  "compresseddatasize",
  "transformmatrix",
  "offset",
  "origin",
  "centerofrotation",
  "anatomicalorientation",
  "elementspacing",
  "dimsize",
  "elementtype",
  "elementnumberofchannels",
  "elementbyteordermsb",
  "headersize",
  "elementdatafile",
  "modality",
  "patientidentityremoved",
]);

const UID_KEY_PATTERNS = ["instanceuid", "uid"];
const DATE_KEY_PATTERNS = ["studydate", "seriesdate", "acquisitiondate", "contentdate", "date"];
const DEVICE_KEYS = new Set(["deviceserialnumber", "stationname", "manufacturer", "model"]);
const SENSITIVE_KEYS = [
  "patientname",
  "patientid",
  "patientsex",
  "patientage",
  "institutionname",
  "referringphysicianname",
  "performingphysicianname",
  "operatorsname",
  "accessionnumber",
  "studyid",
  "studydescription",
  "seriesdescription",
  "deviceserialnumber",
  "stationname",
  "subject",
  "hospital",
  "physician",
  "doctor",
];

function isAlreadyCleanMarker(value: string): boolean {
  const t = value.trim();
  if (!t) return true;
  if (t === "[REDACTED]" || t === "ANONYMOUS" || t === "clean-volume.raw" || t === "19000101") {
    return true;
  }
  if (/^2\.25\.\d+$/.test(t)) return true;
  return false;
}

function classifyMetaImageKey(
  key: string,
  profile: DicomProfile,
): "uid" | "date" | "dob" | "phi" | "safe" {
  const lower = key.trim().toLowerCase();
  if (GEOMETRY_SAFE_KEYS.has(lower)) {
    return "safe";
  }
  if (profile === "retain-device" && DEVICE_KEYS.has(lower)) {
    return "safe";
  }
  if (lower.includes("birthdate") || lower === "dob" || lower.includes("birth")) {
    return "dob";
  }
  if (UID_KEY_PATTERNS.some((suffix) => lower.endsWith(suffix))) {
    return "uid";
  }
  if (DATE_KEY_PATTERNS.some((suffix) => lower.endsWith(suffix))) {
    return "date";
  }
  if (SENSITIVE_KEYS.some((tok) => lower.includes(tok))) {
    return "phi";
  }
  return "safe";
}

function isSensitiveDataFileName(filename: string): boolean {
  const t = filename.trim();
  if (!t || t.toUpperCase() === "LOCAL" || isAlreadyCleanMarker(t)) return false;
  if (/\b(?:mrn|ssn|dob|patient|subject)\b/i.test(t)) return true;
  if (/[A-Z][a-z]+[_-][A-Z][a-z]+/.test(t)) return true;
  return false;
}

/**
 * Checks whether a buffer begins with an ITK / SimpleITK MetaImage (.mhd/.mha) ASCII header.
 */
export function isMetaImageBytes(bytes: Uint8Array): boolean {
  const headLen = Math.min(bytes.byteLength, 4096);
  if (headLen < 20) return false;
  const head = latinDecoder.decode(bytes.subarray(0, headLen));
  return (
    /(?:^|\r?\n)ObjectType\s*=\s*Image\b/i.test(head) &&
    /(?:^|\r?\n)NDims\s*=\s*\d+/i.test(head) &&
    /(?:^|\r?\n)ElementDataFile\s*=/i.test(head)
  );
}

interface ParsedMhdLine {
  kind: "comment" | "kv" | "raw";
  raw: string;
  key?: string;
  value?: string;
}

function splitMetaImageHeaderAndPayload(bytes: Uint8Array): {
  lines: ParsedMhdLine[];
  headerEnd: number;
  newline: "\r\n" | "\n";
  detached: boolean;
} {
  if (!isMetaImageBytes(bytes)) {
    throw new Error("Input buffer is not a valid ITK MetaImage (.mhd/.mha) volume.");
  }

  const lines: ParsedMhdLine[] = [];
  let offset = 0;
  let newline: "\r\n" | "\n" = "\n";
  let detached = true;
  let headerEnd = bytes.byteLength;

  while (offset < bytes.byteLength) {
    let lf = bytes.indexOf(0x0a, offset);
    if (lf === -1) lf = bytes.byteLength;

    let rawEnd = lf;
    if (rawEnd > offset && bytes[rawEnd - 1] === 0x0d) {
      rawEnd -= 1;
      newline = "\r\n";
    }

    const lineText = latinDecoder.decode(bytes.subarray(offset, rawEnd));
    const trimmed = lineText.trim();
    const eqIdx = lineText.indexOf("=");

    if (trimmed.startsWith("#")) {
      lines.push({ kind: "comment", raw: lineText });
    } else if (eqIdx !== -1) {
      const key = lineText.slice(0, eqIdx).trim();
      const value = lineText.slice(eqIdx + 1).trim();
      lines.push({ kind: "kv", raw: lineText, key, value });
      if (key.toLowerCase() === "elementdatafile") {
        headerEnd = lf < bytes.byteLength ? lf + 1 : bytes.byteLength;
        detached = value.toUpperCase() !== "LOCAL";
        if (!detached) {
          break;
        }
      }
    } else if (trimmed.length > 0) {
      lines.push({ kind: "raw", raw: lineText });
    }

    offset = lf < bytes.byteLength ? lf + 1 : bytes.byteLength;
  }

  return { lines, headerEnd, newline, detached };
}

export function inspectMetaImage(bytes: Uint8Array): MetaImageHeaderInspectResult {
  const { lines, headerEnd, detached } = splitMetaImageHeaderAndPayload(bytes);
  const voxelPayload = detached ? new Uint8Array(0) : bytes.subarray(headerEnd);

  let objectType = "Image";
  let nDims = 0;
  let dimSize: number[] = [];
  let elementSpacing = "";
  let offsetStr = "";
  let transformMatrix = "";
  let elementType = "";
  let elementDataFile = "";
  const comments: string[] = [];
  const keyValues: Record<string, string> = {};

  for (const line of lines) {
    if (line.kind === "comment") {
      comments.push(line.raw);
    } else if (line.kind === "kv" && line.key) {
      const lower = line.key.toLowerCase();
      const val = line.value ?? "";
      keyValues[line.key] = val;
      if (lower === "objecttype") objectType = val;
      else if (lower === "ndims") nDims = Number.parseInt(val, 10) || 0;
      else if (lower === "dimsize") {
        dimSize = val
          .split(/\s+/)
          .filter(Boolean)
          .map((n) => Number.parseInt(n, 10) || 0);
      } else if (lower === "elementspacing") elementSpacing = val;
      else if (lower === "offset" || lower === "origin") offsetStr = val;
      else if (lower === "transformmatrix") transformMatrix = val;
      else if (lower === "elementtype") elementType = val;
      else if (lower === "elementdatafile") elementDataFile = val;
    }
  }

  return {
    objectType,
    nDims,
    dimSize,
    elementSpacing,
    offset: offsetStr,
    transformMatrix,
    elementType,
    elementDataFile,
    detachedHeader: detached,
    comments,
    keyValues,
    headerByteLength: headerEnd,
    voxelByteLength: voxelPayload.byteLength,
    voxelSha256: sha256HexBytes(voxelPayload),
  };
}

export function scanMetaImage(
  bytes: Uint8Array,
  profile: DicomProfile = "basic",
): MetaImageScanResult {
  const header = inspectMetaImage(bytes);
  const findings: MetaImagePhiFinding[] = [];

  for (const comment of header.comments) {
    findings.push({
      kind: "comment",
      key: "#",
      severity: "high",
      action: "removed",
      maskedValue: maskDicomValue(comment),
      detail: "Free-text MetaImage # comment header stripped during de-identification",
    });
  }

  if (isSensitiveDataFileName(header.elementDataFile)) {
    findings.push({
      kind: "data-file",
      key: "ElementDataFile",
      severity: "high",
      action: "replaced",
      maskedValue: maskDicomValue(header.elementDataFile),
      detail: "Detached MetaImage ElementDataFile path references sensitive identifier",
    });
  }

  for (const [key, val] of Object.entries(header.keyValues)) {
    if (!val || isAlreadyCleanMarker(val)) continue;
    const cls = classifyMetaImageKey(key, profile);
    if (cls === "safe") continue;

    if (cls === "uid") {
      findings.push({
        kind: "key-value",
        key,
        severity: "high",
        action: "uid-remapped",
        maskedValue: maskDicomValue(val),
        detail: `MetaImage UID key '${key}' remapped deterministically to 2.25.*`,
      });
    } else if (cls === "dob") {
      const compactDob = val.replace(/-/g, "").trim();
      const year = /^\d{8}$/.test(compactDob) ? Number(compactDob.slice(0, 4)) : undefined;
      if (
        profile === "retain-dates-shifted" &&
        (compactDob === "19000101" || (year !== undefined && 2026 - year <= 89))
      ) {
        continue;
      }
      findings.push({
        kind: "key-value",
        key,
        severity: "critical",
        action: profile === "retain-dates-shifted" ? "date-shifted" : "replaced",
        maskedValue: maskDicomValue(val),
        detail: `MetaImage birth date key '${key}' capped/redacted`,
      });
    } else if (cls === "date") {
      if (profile === "retain-dates-shifted") {
        continue;
      }
      findings.push({
        kind: "key-value",
        key,
        severity: "medium",
        action: "replaced",
        maskedValue: maskDicomValue(val),
        detail: `MetaImage clinical date key '${key}' redacted`,
      });
    } else {
      findings.push({
        kind: "key-value",
        key,
        severity: "critical",
        action: "replaced",
        maskedValue: maskDicomValue(val),
        detail: `MetaImage sensitive metadata key '${key}' scrubbed`,
      });
    }
  }

  const pseudo = findings.map((f) => ({ severity: f.severity }));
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
 * De-identifies an ITK MetaImage (.mhd/.mha) volume preserving spatial geometry and binary voxel SHA-256.
 */
export function deidentifyMetaImage(
  bytes: Uint8Array,
  options: MetaImageDeidentifyOptions = {},
): MetaImageDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const stripComments = options.stripComments ?? true;

  const beforeScan = scanMetaImage(bytes, profile);
  const { lines, headerEnd, newline, detached } = splitMetaImageHeaderAndPayload(bytes);
  const voxelPayload = detached ? new Uint8Array(0) : bytes.subarray(headerEnd);

  const vault: UidVaultData = options.vault
    ? {
        ...options.vault,
        uidMap: { ...options.vault.uidMap },
        dateShifts: { ...options.vault.dateShifts },
      }
    : createEmptyVault(profile);

  const patKey =
    beforeScan.header.keyValues.PatientID ??
    beforeScan.header.keyValues.PatientName ??
    "mhd-subject";
  const shiftDays = vault.dateShifts[patKey] ?? deriveDicomShiftDays(secret, patKey);
  if (profile === "retain-dates-shifted") {
    vault.dateShifts[patKey] = shiftDays;
  }

  let remappedUids = 0;
  let clearedComments = 0;
  let redactedKeys = 0;
  let hasPatientIdentityRemoved = false;
  const outLines: string[] = [];

  for (const line of lines) {
    if (line.kind === "comment") {
      if (stripComments) {
        clearedComments += 1;
        continue;
      }
      outLines.push(line.raw);
      continue;
    }

    if (line.kind === "kv" && line.key) {
      const key = line.key;
      const lower = key.toLowerCase();
      const val = line.value ?? "";

      if (lower === "patientidentityremoved") {
        hasPatientIdentityRemoved = true;
        outLines.push(`${key} = YES`);
        continue;
      }

      if (lower === "elementdatafile" && isSensitiveDataFileName(val)) {
        redactedKeys += 1;
        outLines.push(`${key} = clean-volume.raw`);
        continue;
      }

      if (!val || isAlreadyCleanMarker(val)) {
        outLines.push(line.raw);
        continue;
      }

      const cls = classifyMetaImageKey(key, profile);
      if (cls === "uid") {
        const mapped = vault.uidMap[val] ?? deriveDicomUid(secret, val);
        vault.uidMap[val] = mapped;
        remappedUids += 1;
        outLines.push(`${key} = ${mapped}`);
      } else if (cls === "dob") {
        redactedKeys += 1;
        const cleanDob =
          profile === "retain-dates-shifted"
            ? shiftDicomDate(val, shiftDays, true)
            : lower.includes("date")
              ? "19000101"
              : "[REDACTED]";
        outLines.push(`${key} = ${cleanDob}`);
      } else if (cls === "date") {
        redactedKeys += 1;
        const cleanDate =
          profile === "retain-dates-shifted" ? shiftDicomDate(val, shiftDays, false) : "[REDACTED]";
        outLines.push(`${key} = ${cleanDate}`);
      } else if (cls === "phi") {
        redactedKeys += 1;
        const cleanVal = lower === "patientname" ? "ANONYMOUS" : "[REDACTED]";
        outLines.push(`${key} = ${cleanVal}`);
      } else {
        outLines.push(line.raw);
      }
      continue;
    }

    outLines.push(line.raw);
  }

  if (!hasPatientIdentityRemoved) {
    const dfIdx = outLines.findIndex((l) => /^ElementDataFile\s*=/i.test(l));
    const marker = "PatientIdentityRemoved = YES";
    if (dfIdx !== -1) {
      outLines.splice(dfIdx, 0, marker);
    } else {
      outLines.push(marker);
    }
  }

  const headerOutBytes = utf8Encoder.encode(`${outLines.join(newline)}${newline}`);
  const outBytes = new Uint8Array(headerOutBytes.byteLength + voxelPayload.byteLength);
  outBytes.set(headerOutBytes, 0);
  if (voxelPayload.byteLength > 0) {
    outBytes.set(voxelPayload, headerOutBytes.byteLength);
  }

  const signedVault = signUidVault(vault, secret);
  const afterScan = scanMetaImage(outBytes, profile);

  return {
    outputBytes: outBytes,
    fileSize: outBytes.byteLength,
    scoreBefore: beforeScan.score,
    scoreAfter: afterScan.score,
    gradeAfter: afterScan.grade,
    remappedUids,
    clearedComments,
    redactedKeys,
    findings: beforeScan.findings,
    vault: signedVault,
    voxelSha256Before: beforeScan.header.voxelSha256,
    voxelSha256After: afterScan.header.voxelSha256,
    voxelPayloadPreserved: beforeScan.header.voxelSha256 === afterScan.header.voxelSha256,
  };
}

/**
 * Builds a synthetic ITK MetaImage (.mha) 4x4x2 INT16 registration volume containing sample PHI & UIDs.
 */
export function buildSampleMetaImageBytes(): Uint8Array {
  const headerLines = [
    "ObjectType = Image",
    "NDims = 3",
    "BinaryData = True",
    "BinaryDataByteOrderMSB = False",
    "CompressedData = False",
    "TransformMatrix = 1 0 0 0 1 0 0 0 1",
    "Offset = -80.5 -95.0 -40.0",
    "CenterOfRotation = 0 0 0",
    "AnatomicalOrientation = LPS",
    "ElementSpacing = 0.75 0.75 1.5",
    "DimSize = 4 4 2",
    "ElementType = MET_SHORT",
    "Modality = CT",
    "# Exported by SimpleITK-Elastix for patient Eleanor Vance (MRN-55190, SSN 123-45-6789)",
    "PatientName = Vance^Eleanor",
    "PatientID = MRN-55190",
    "PatientBirthDate = 19320814",
    "StudyDate = 20260514",
    "StudyInstanceUID = 1.2.840.113619.2.55.3.991234.10",
    "SeriesInstanceUID = 1.2.840.113619.2.55.3.991234.11",
    "InstitutionName = General Radiology Clinic",
    "ReferringPhysicianName = Brooks^Emily",
    "AccessionNumber = ACC-77891",
    "ElementDataFile = LOCAL",
  ];
  const headerBytes = utf8Encoder.encode(`${headerLines.join("\n")}\n`);
  const voxelBytes = new Uint8Array(4 * 4 * 2 * 2);
  const view = new DataView(voxelBytes.buffer);
  for (let i = 0; i < 32; i++) {
    view.setInt16(i * 2, (i * 19 - 200) & 0x7fff, true);
  }
  const combined = new Uint8Array(headerBytes.byteLength + voxelBytes.byteLength);
  combined.set(headerBytes, 0);
  combined.set(voxelBytes, headerBytes.byteLength);
  return combined;
}
