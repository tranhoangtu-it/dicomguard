import { sha256HexBytes } from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, Severity } from "./types.js";

export interface Analyze75HeaderInspectResult {
  fileSize: number;
  littleEndian: boolean;
  datatype: number;
  bitpix: number;
  dim: number[];
  pixdim: number[];
  voxOffset: number;
  orient: number;
  dbName: string;
  descrip: string;
  auxFile: string;
  generated: string;
  scannum: string;
  patientId: string;
  expDate: string;
  expTime: string;
  histUn0: string;
  voxelBytes: number;
  voxelSha256: string;
}

export interface Analyze75PhiFinding {
  field:
    | "db_name"
    | "descrip"
    | "aux_file"
    | "generated"
    | "scannum"
    | "patient_id"
    | "exp_date"
    | "exp_time"
    | "hist_un0";
  byteOffset: number;
  byteLength: number;
  severity: Severity;
  maskedValue: string;
  detail: string;
}

export interface Analyze75ScanResult {
  header: Analyze75HeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: Analyze75PhiFinding[];
}

export interface Analyze75DeidentifyOptions {
  replacementDescrip?: string;
}

export interface Analyze75DeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findings: Analyze75PhiFinding[];
  voxelSha256Before: string;
  voxelSha256After: string;
  voxelPayloadPreserved: boolean;
}

const ANALYZE_HEADER_SIZE = 348;
const CLEAN_DESCRIP_MARKER = "dicomguard-clean";

const asciiDecoder = new TextDecoder("latin1");
const asciiEncoder = new TextEncoder();

function decodeFixedAscii(bytes: Uint8Array, start: number, length: number): string {
  const slice = bytes.subarray(start, Math.min(bytes.length, start + length));
  let end = slice.length;
  for (let i = 0; i < slice.length; i++) {
    if (slice[i] === 0) {
      end = i;
      break;
    }
  }
  const raw = asciiDecoder.decode(slice.subarray(0, end));
  let cleaned = "";
  let prevSpace = false;
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      if (!prevSpace) {
        cleaned += " ";
        prevSpace = true;
      }
    } else {
      cleaned += raw[i] ?? "";
      prevSpace = false;
    }
  }
  return cleaned.trim();
}

function writeFixedAscii(target: Uint8Array, start: number, length: number, text = ""): void {
  target.fill(0, start, Math.min(target.length, start + length));
  if (!text) return;
  const encoded = asciiEncoder.encode(text);
  const copyLen = Math.min(encoded.length, length);
  target.set(encoded.subarray(0, copyLen), start);
}

function hasNiftiMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < ANALYZE_HEADER_SIZE) return false;
  const m0 = bytes[344];
  const m1 = bytes[345];
  const m2 = bytes[346];
  const m3 = bytes[347];
  const isNp1 = m0 === 0x6e && m1 === 0x2b && m2 === 0x31 && m3 === 0x00;
  const isNi1 = m0 === 0x6e && m1 === 0x69 && m2 === 0x31 && m3 === 0x00;
  return isNp1 || isNi1;
}

function detectEndianness(bytes: Uint8Array): boolean | null {
  if (bytes.byteLength < ANALYZE_HEADER_SIZE || hasNiftiMagic(bytes)) {
    return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getInt32(0, true) === ANALYZE_HEADER_SIZE) {
    const dim0 = view.getInt16(40, true);
    if (dim0 >= 1 && dim0 <= 7) return true;
  }
  if (view.getInt32(0, false) === ANALYZE_HEADER_SIZE) {
    const dim0 = view.getInt16(40, false);
    if (dim0 >= 1 && dim0 <= 7) return false;
  }
  return null;
}

/**
 * Returns true when `bytes` starts with an Analyze 7.5 (348-byte `sizeof_hdr`) neuroimaging header
 * without NIfTI-1 magic bytes (`"n+1"` / `"ni1"`), supporting little- and big-endian byte orders.
 */
export function isAnalyze75Bytes(bytes: Uint8Array): boolean {
  return detectEndianness(bytes) !== null;
}

/**
 * Parses an Analyze 7.5 `.hdr` (or combined `.hdr` + trailing payload) buffer, extracting geometry
 * fields, PHI history slots, and the trailing payload SHA-256 checksum.
 */
export function inspectAnalyze75(bytes: Uint8Array): Analyze75HeaderInspectResult {
  const le = detectEndianness(bytes);
  if (le === null) {
    throw new Error(
      "Invalid Analyze 7.5 header: expected sizeof_hdr=348, dim[0] in 1..7, and non-NIfTI magic.",
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const dim: number[] = [];
  for (let i = 0; i < 8; i++) {
    dim.push(view.getInt16(40 + i * 2, le));
  }
  const datatype = view.getInt16(70, le);
  const bitpix = view.getInt16(72, le);

  const pixdim: number[] = [];
  for (let i = 0; i < 8; i++) {
    pixdim.push(Number(view.getFloat32(76 + i * 4, le).toFixed(4)));
  }

  const voxOffset = Math.trunc(view.getFloat32(108, le));
  const orient = bytes[252] ?? 0;

  const trailingSlice = bytes.subarray(ANALYZE_HEADER_SIZE);
  return {
    fileSize: bytes.byteLength,
    littleEndian: le,
    datatype,
    bitpix,
    dim,
    pixdim,
    voxOffset,
    orient,
    dbName: decodeFixedAscii(bytes, 14, 18),
    descrip: decodeFixedAscii(bytes, 148, 80),
    auxFile: decodeFixedAscii(bytes, 228, 24),
    generated: decodeFixedAscii(bytes, 263, 10),
    scannum: decodeFixedAscii(bytes, 273, 10),
    patientId: decodeFixedAscii(bytes, 283, 10),
    expDate: decodeFixedAscii(bytes, 293, 10),
    expTime: decodeFixedAscii(bytes, 303, 10),
    histUn0: decodeFixedAscii(bytes, 313, 3),
    voxelBytes: trailingSlice.byteLength,
    voxelSha256: sha256HexBytes(trailingSlice),
  };
}

/**
 * Audits an Analyze 7.5 binary header for PHI in `db_name`, `descrip`, `aux_file`,
 * `generated`, `scannum`, `patient_id`, `exp_date`, `exp_time`, and `hist_un0`.
 */
export function scanAnalyze75(bytes: Uint8Array): Analyze75ScanResult {
  const header = inspectAnalyze75(bytes);
  const findings: Analyze75PhiFinding[] = [];

  const checkSlot = (
    field: Analyze75PhiFinding["field"],
    val: string,
    byteOffset: number,
    byteLength: number,
    severity: Severity,
    detail: string,
  ): void => {
    if (!val) return;
    if (field === "descrip" && val === CLEAN_DESCRIP_MARKER) return;
    findings.push({
      field,
      byteOffset,
      byteLength,
      severity,
      maskedValue: maskDicomValue(val),
      detail,
    });
  };

  checkSlot(
    "db_name",
    header.dbName,
    14,
    18,
    "high",
    "Analyze db_name[18] frequently stores patient name or study accession ID.",
  );
  checkSlot(
    "descrip",
    header.descrip,
    148,
    80,
    "high",
    "Analyze hist.descrip[80] contains free-text scan notes, patient, or site metadata.",
  );
  checkSlot(
    "aux_file",
    header.auxFile,
    228,
    24,
    "medium",
    "Analyze hist.aux_file[24] may encode source clinical paths or operator names.",
  );
  checkSlot(
    "generated",
    header.generated,
    263,
    10,
    "medium",
    "Analyze hist.generated[10] records workstation, operator, or clinical site strings.",
  );
  checkSlot(
    "scannum",
    header.scannum,
    273,
    10,
    "high",
    "Analyze hist.scannum[10] stores clinical scan or accession identifier.",
  );
  checkSlot(
    "patient_id",
    header.patientId,
    283,
    10,
    "critical",
    "Analyze hist.patient_id[10] stores direct patient medical record identifier.",
  );
  checkSlot(
    "exp_date",
    header.expDate,
    293,
    10,
    "high",
    "Analyze hist.exp_date[10] stores exact clinical exam or acquisition date.",
  );
  checkSlot(
    "exp_time",
    header.expTime,
    303,
    10,
    "medium",
    "Analyze hist.exp_time[10] stores clinical exam timestamp.",
  );
  checkSlot(
    "hist_un0",
    header.histUn0,
    313,
    3,
    "low",
    "Analyze hist.hist_un0[3] contains non-zero custom header metadata.",
  );

  const summary = computeScanScore(findings);
  return {
    header,
    score: summary.score,
    grade: summary.grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies an Analyze 7.5 header by clearing PHI history fields while keeping image
 * dimensions, voxel spacing, originator coordinates, and trailing payload SHA-256 intact.
 */
export function deidentifyAnalyze75(
  bytes: Uint8Array,
  options: Analyze75DeidentifyOptions = {},
): Analyze75DeidentifyResult {
  const before = scanAnalyze75(bytes);
  const out = new Uint8Array(bytes);
  const marker = options.replacementDescrip ?? CLEAN_DESCRIP_MARKER;

  writeFixedAscii(out, 14, 18, "");
  writeFixedAscii(out, 148, 80, marker);
  writeFixedAscii(out, 228, 24, "");
  writeFixedAscii(out, 263, 10, "");
  writeFixedAscii(out, 273, 10, "");
  writeFixedAscii(out, 283, 10, "");
  writeFixedAscii(out, 293, 10, "");
  writeFixedAscii(out, 303, 10, "");
  writeFixedAscii(out, 313, 3, "");

  const after = scanAnalyze75(out);
  const voxelSha256After = after.header.voxelSha256;
  return {
    outputBytes: out,
    fileSize: out.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    findings: before.findings,
    voxelSha256Before: before.header.voxelSha256,
    voxelSha256After,
    voxelPayloadPreserved: before.header.voxelSha256 === voxelSha256After,
  };
}

/**
 * Generates a synthetic Analyze 7.5 (348-byte header + 32-byte voxel test block) fixture
 * containing patient_id, exp_date, db_name, descrip, scannum, and aux_file PHI.
 */
export function buildSampleAnalyze75Bytes(littleEndian = true): Uint8Array {
  const payload = new Uint8Array(32);
  for (let i = 0; i < payload.length; i++) {
    payload[i] = (i * 19 + 7) & 0xff;
  }
  const buf = new Uint8Array(ANALYZE_HEADER_SIZE + payload.byteLength);
  buf.set(payload, ANALYZE_HEADER_SIZE);

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setInt32(0, ANALYZE_HEADER_SIZE, littleEndian);
  writeFixedAscii(buf, 4, 10, "dsr");
  writeFixedAscii(buf, 14, 18, "SUBJ-ANA-402");
  view.setInt32(32, 16384, littleEndian);
  buf[38] = "r".charCodeAt(0);

  const dims = [3, 64, 64, 32, 1, 0, 0, 0];
  for (let i = 0; i < dims.length; i++) {
    view.setInt16(40 + i * 2, dims[i] ?? 0, littleEndian);
  }
  view.setInt16(70, 4, littleEndian); // signed short INT16
  view.setInt16(72, 16, littleEndian);

  const pixdims = [0, 1.0, 1.0, 1.5, 0, 0, 0, 0];
  for (let i = 0; i < pixdims.length; i++) {
    view.setFloat32(76 + i * 4, pixdims[i] ?? 0, littleEndian);
  }
  view.setFloat32(108, 0, littleEndian);
  view.setInt32(140, 2048, littleEndian);

  writeFixedAscii(buf, 148, 80, "MRI T1 - Doe John - Dr. Elena Rostova");
  writeFixedAscii(buf, 228, 24, "clinic_t1_rostova.mat");
  buf[252] = 0; // transverse unflipped
  writeFixedAscii(buf, 253, 10, "32,32,16"); // SPM originator preserved
  writeFixedAscii(buf, 263, 10, "SPM12-LAB");
  writeFixedAscii(buf, 273, 10, "ACC-99182");
  writeFixedAscii(buf, 283, 10, "MRN448210");
  writeFixedAscii(buf, 293, 10, "2026-03-14");
  writeFixedAscii(buf, 303, 10, "14:22:09");
  buf[313] = 0x58; // 'X' non-zero hist_un0[0]

  return buf;
}
