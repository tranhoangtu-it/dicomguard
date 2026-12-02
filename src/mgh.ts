import { sha256HexBytes } from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, Severity } from "./types.js";

export type MghDataTypeName = "MRI_UCHAR" | "MRI_INT" | "MRI_FLOAT" | "MRI_SHORT";

export interface MghScanParams {
  tr: number;
  flipAngle: number;
  te: number;
  ti: number;
  fov: number;
}

export interface MghHeaderInspectResult {
  fileSize: number;
  version: number;
  width: number;
  height: number;
  depth: number;
  nframes: number;
  dataType: number;
  dataTypeName: MghDataTypeName;
  bytesPerVoxel: number;
  dof: number;
  goodRASFlag: number;
  spacing: [number, number, number];
  xRas: [number, number, number];
  yRas: [number, number, number];
  zRas: [number, number, number];
  cRas: [number, number, number];
  hasScanParams: boolean;
  scanParams: MghScanParams | null;
  provenanceByteLength: number;
  provenancePreview: string;
  headerPaddingDirty: boolean;
  voxelOffset: number;
  voxelBytes: number;
  voxelSha256: string;
}

export interface MghPhiFinding {
  region: "header-padding" | "provenance-footer";
  key: string;
  byteOffset: number;
  byteLength: number;
  severity: Severity;
  action: "stripped" | "zeroed";
  maskedValue: string;
  detail: string;
}

export interface MghScanResult {
  header: MghHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: MghPhiFinding[];
}

export interface MghDeidentifyOptions {
  keepScanParams?: boolean;
}

export interface MghDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  strippedProvenanceBytes: number;
  clearedPaddingBytes: number;
  scanParamsPreserved: boolean;
  findings: MghPhiFinding[];
  voxelSha256Before: string;
  voxelSha256After: string;
  voxelPayloadPreserved: boolean;
}

const MGH_HEADER_SIZE = 284;
const MGH_RAS_END = 90;
const MGH_SCAN_PARAMS_SIZE = 20;

const MGH_TYPES: Record<number, { name: MghDataTypeName; bytesPerVoxel: number }> = {
  0: { name: "MRI_UCHAR", bytesPerVoxel: 1 },
  1: { name: "MRI_INT", bytesPerVoxel: 4 },
  3: { name: "MRI_FLOAT", bytesPerVoxel: 4 },
  4: { name: "MRI_SHORT", bytesPerVoxel: 2 },
};

const latinDecoder = new TextDecoder("latin1");
const utf8Encoder = new TextEncoder();

function decodeReadableAscii(bytes: Uint8Array): string {
  const raw = latinDecoder.decode(bytes);
  let out = "";
  let prevSpace = false;
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += raw[i] ?? "";
      prevSpace = false;
    } else if (!prevSpace && out.length > 0) {
      out += " ";
      prevSpace = true;
    }
  }
  return out.trim();
}

function parseHeaderLayout(bytes: Uint8Array): {
  width: number;
  height: number;
  depth: number;
  nframes: number;
  dataType: number;
  dataTypeName: MghDataTypeName;
  bytesPerVoxel: number;
  dof: number;
  goodRASFlag: number;
  voxelByteLength: number;
} | null {
  if (bytes.byteLength < MGH_HEADER_SIZE) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getInt32(0, false);
  if (version !== 1) return null;

  const width = view.getInt32(4, false);
  const height = view.getInt32(8, false);
  const depth = view.getInt32(12, false);
  const nframes = view.getInt32(16, false);
  const dataType = view.getInt32(20, false);
  const dof = view.getInt32(24, false);
  const goodRASFlag = view.getInt16(28, false);

  const typeInfo = MGH_TYPES[dataType];
  if (!typeInfo) return null;
  if (goodRASFlag !== 0 && goodRASFlag !== 1) return null;
  if (width <= 0 || height <= 0 || depth <= 0 || nframes <= 0) return null;

  const voxelCount = width * height * depth * nframes;
  if (!Number.isSafeInteger(voxelCount) || voxelCount <= 0) return null;
  const voxelByteLength = voxelCount * typeInfo.bytesPerVoxel;
  if (
    !Number.isSafeInteger(voxelByteLength) ||
    MGH_HEADER_SIZE + voxelByteLength > bytes.byteLength
  ) {
    return null;
  }

  return {
    width,
    height,
    depth,
    nframes,
    dataType,
    dataTypeName: typeInfo.name,
    bytesPerVoxel: typeInfo.bytesPerVoxel,
    dof,
    goodRASFlag,
    voxelByteLength,
  };
}

function readScanParamsIfValid(
  view: DataView,
  footerStart: number,
  remaining: number,
): MghScanParams | null {
  if (remaining < MGH_SCAN_PARAMS_SIZE) return null;
  const tr = Number(view.getFloat32(footerStart, false).toFixed(4));
  const flipAngle = Number(view.getFloat32(footerStart + 4, false).toFixed(4));
  const te = Number(view.getFloat32(footerStart + 8, false).toFixed(4));
  const ti = Number(view.getFloat32(footerStart + 12, false).toFixed(4));
  const fov = Number(view.getFloat32(footerStart + 16, false).toFixed(4));
  const vals = [tr, flipAngle, te, ti, fov];
  if (!vals.every((v) => Number.isFinite(v) && v >= 0 && v < 1_000_000)) {
    return null;
  }
  return { tr, flipAngle, te, ti, fov };
}

/**
 * Checks whether a buffer begins with a valid FreeSurfer `.mgh` v1 big-endian binary header.
 */
export function isMghBytes(bytes: Uint8Array): boolean {
  return parseHeaderLayout(bytes) !== null;
}

/**
 * Inspects FreeSurfer `.mgh` 284-byte binary geometry, RAS cosine matrix, optional MRI acquisition
 * floats, post-voxel provenance tags, and voxel payload SHA-256.
 */
export function inspectMgh(bytes: Uint8Array): MghHeaderInspectResult {
  const layout = parseHeaderLayout(bytes);
  if (!layout) {
    throw new Error(
      "Invalid FreeSurfer MGH binary: expected version=1 big-endian 284-byte header.",
    );
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const f32 = (offset: number): number => Number(view.getFloat32(offset, false).toFixed(4));

  const spacing: [number, number, number] = [f32(30), f32(34), f32(38)];
  const xRas: [number, number, number] = [f32(42), f32(46), f32(50)];
  const yRas: [number, number, number] = [f32(54), f32(58), f32(62)];
  const zRas: [number, number, number] = [f32(66), f32(70), f32(74)];
  const cRas: [number, number, number] = [f32(78), f32(82), f32(86)];

  let headerPaddingDirty = false;
  for (let i = MGH_RAS_END; i < MGH_HEADER_SIZE; i++) {
    if (bytes[i] !== 0) {
      headerPaddingDirty = true;
      break;
    }
  }

  const footerStart = MGH_HEADER_SIZE + layout.voxelByteLength;
  const footerRemaining = bytes.byteLength - footerStart;
  const scanParams = readScanParamsIfValid(view, footerStart, footerRemaining);
  const provenanceOffset = scanParams ? footerStart + MGH_SCAN_PARAMS_SIZE : footerStart;
  const provenanceSlice = bytes.subarray(provenanceOffset);
  const provenancePreview =
    provenanceSlice.byteLength > 0 ? decodeReadableAscii(provenanceSlice).slice(0, 160) : "";

  const voxelSlice = bytes.subarray(MGH_HEADER_SIZE, footerStart);
  return {
    fileSize: bytes.byteLength,
    version: 1,
    width: layout.width,
    height: layout.height,
    depth: layout.depth,
    nframes: layout.nframes,
    dataType: layout.dataType,
    dataTypeName: layout.dataTypeName,
    bytesPerVoxel: layout.bytesPerVoxel,
    dof: layout.dof,
    goodRASFlag: layout.goodRASFlag,
    spacing,
    xRas,
    yRas,
    zRas,
    cRas,
    hasScanParams: scanParams !== null,
    scanParams,
    provenanceByteLength: provenanceSlice.byteLength,
    provenancePreview,
    headerPaddingDirty,
    voxelOffset: MGH_HEADER_SIZE,
    voxelBytes: voxelSlice.byteLength,
    voxelSha256: sha256HexBytes(voxelSlice),
  };
}

/**
 * Audits a FreeSurfer `.mgh` neuroimaging volume for leaked subject IDs, hospital paths,
 * command-line history in trailing provenance tags, or non-zero reserved header bytes.
 */
export function scanMgh(bytes: Uint8Array): MghScanResult {
  const header = inspectMgh(bytes);
  const findings: MghPhiFinding[] = [];

  if (header.headerPaddingDirty) {
    const padPreview = decodeReadableAscii(bytes.subarray(MGH_RAS_END, MGH_HEADER_SIZE));
    findings.push({
      region: "header-padding",
      key: "unused_space[90..284]",
      byteOffset: MGH_RAS_END,
      byteLength: MGH_HEADER_SIZE - MGH_RAS_END,
      severity: padPreview.length > 0 ? "high" : "medium",
      action: "zeroed",
      maskedValue: padPreview ? maskDicomValue(padPreview) : "non-zero padding",
      detail: "Reserved bytes 90..284 in MGH header contain non-zero residual metadata",
    });
  }

  const provenanceOffset =
    header.voxelOffset + header.voxelBytes + (header.hasScanParams ? MGH_SCAN_PARAMS_SIZE : 0);
  if (header.provenanceByteLength > 0) {
    const provText = decodeReadableAscii(bytes.subarray(provenanceOffset));
    const hasIdentitySignal =
      /(patient|subject|mrn|dob|birth|hospital|clinic|physician|mri_convert|\/[^\s]+)/i.test(
        provText,
      );
    findings.push({
      region: "provenance-footer",
      key: "freesurfer_tags",
      byteOffset: provenanceOffset,
      byteLength: header.provenanceByteLength,
      severity: hasIdentitySignal ? "critical" : "high",
      action: "stripped",
      maskedValue: provText ? maskDicomValue(provText.slice(0, 48)) : "<binary provenance tags>",
      detail: `Post-voxel FreeSurfer footer contains ${header.provenanceByteLength} bytes of provenance/history tags`,
    });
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

/**
 * De-identifies a FreeSurfer `.mgh` binary volume by zeroing reserved header padding (`90..284`) and
 * stripping trailing FreeSurfer command/history/tag provenance while preserving 100% of volume
 * dimensions, RAS cosine matrix, optional scan acquisition floats (TR/TE/TI/flip/FOV), and voxels.
 */
export function deidentifyMgh(
  bytes: Uint8Array,
  options: MghDeidentifyOptions = {},
): MghDeidentifyResult {
  const before = scanMgh(bytes);
  const keepScanParams = options.keepScanParams ?? true;
  const header = before.header;
  const footerStart = header.voxelOffset + header.voxelBytes;
  const keepParamsBytes = keepScanParams && header.hasScanParams ? MGH_SCAN_PARAMS_SIZE : 0;
  const cleanLength = footerStart + keepParamsBytes;

  const out = new Uint8Array(cleanLength);
  out.set(bytes.subarray(0, cleanLength), 0);

  let clearedPaddingBytes = 0;
  for (let i = MGH_RAS_END; i < MGH_HEADER_SIZE; i++) {
    if (out[i] !== 0) {
      out[i] = 0;
      clearedPaddingBytes += 1;
    }
  }

  const after = scanMgh(out);
  return {
    outputBytes: out,
    fileSize: out.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    strippedProvenanceBytes: header.provenanceByteLength,
    clearedPaddingBytes,
    scanParamsPreserved: keepParamsBytes === MGH_SCAN_PARAMS_SIZE,
    findings: before.findings,
    voxelSha256Before: header.voxelSha256,
    voxelSha256After: after.header.voxelSha256,
    voxelPayloadPreserved: header.voxelSha256 === after.header.voxelSha256,
  };
}

/**
 * Builds a synthetic FreeSurfer `.mgh` v1 3D MRI volume containing RAS orientation matrices,
 * TR/TE/TI/FOV acquisition floats, and realistic FreeSurfer footer provenance PHI for testing.
 */
export function buildSampleMghBytes(): Uint8Array {
  const width = 4;
  const height = 4;
  const depth = 2;
  const nframes = 1;
  const voxelCount = width * height * depth * nframes;
  const voxelByteLength = voxelCount * 2; // MRI_SHORT

  const provenance = utf8Encoder.encode(
    [
      "MGH_TAG_CMDLINE: mri_convert /pacs/archive/Patient_Eleanor_Vance_MRN-88412/T1w_20260412.dcm /freesurfer/subjects/Vance_Eleanor/mri/orig/001.mgz",
      "PatientBirthDate=1964-08-19 StudyDate=2026-04-12 Attending=Dr.Nguyen",
    ].join("\n"),
  );

  const totalSize =
    MGH_HEADER_SIZE + voxelByteLength + MGH_SCAN_PARAMS_SIZE + provenance.byteLength;
  const buf = new Uint8Array(totalSize);
  const view = new DataView(buf.buffer);

  view.setInt32(0, 1, false); // version = 1
  view.setInt32(4, width, false);
  view.setInt32(8, height, false);
  view.setInt32(12, depth, false);
  view.setInt32(16, nframes, false);
  view.setInt32(20, 4, false); // MRI_SHORT
  view.setInt32(24, 0, false); // dof
  view.setInt16(28, 1, false); // goodRASFlag

  // Voxel spacing (1.0 mm isotropic)
  view.setFloat32(30, 1.0, false);
  view.setFloat32(34, 1.0, false);
  view.setFloat32(38, 1.0, false);

  // RAS identity direction cosines (x_ras, y_ras, z_ras)
  view.setFloat32(42, -1.0, false);
  view.setFloat32(46, 0.0, false);
  view.setFloat32(50, 0.0, false);
  view.setFloat32(54, 0.0, false);
  view.setFloat32(58, 0.0, false);
  view.setFloat32(62, -1.0, false);
  view.setFloat32(66, 0.0, false);
  view.setFloat32(70, 1.0, false);
  view.setFloat32(74, 0.0, false);

  // c_ras center
  view.setFloat32(78, 2.5, false);
  view.setFloat32(82, -1.5, false);
  view.setFloat32(86, 4.0, false);

  // Write subtle reserved padding provenance leak at byte 90
  const padLeak = utf8Encoder.encode("SUBJECT=Eleanor_Vance");
  buf.set(padLeak, MGH_RAS_END);

  // Deterministic INT16 phantom voxel values
  for (let i = 0; i < voxelCount; i++) {
    view.setInt16(MGH_HEADER_SIZE + i * 2, ((i * 73) % 1024) + 120, false);
  }

  // Acquisition scan parameters (TR, flipAngle, TE, TI, FOV)
  const footerStart = MGH_HEADER_SIZE + voxelByteLength;
  view.setFloat32(footerStart, 2300.0, false);
  view.setFloat32(footerStart + 4, 0.1571, false);
  view.setFloat32(footerStart + 8, 2.98, false);
  view.setFloat32(footerStart + 12, 900.0, false);
  view.setFloat32(footerStart + 16, 256.0, false);

  // Trailing FreeSurfer command-line & identity provenance tags
  buf.set(provenance, footerStart + MGH_SCAN_PARAMS_SIZE);
  return buf;
}
