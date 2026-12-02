import { sha256HexBytes } from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, Severity } from "./types.js";

export interface NiftiExtensionInfo {
  offset: number;
  esize: number;
  ecode: number;
  preview: string;
}

export interface NiftiHeaderInspectResult {
  fileSize: number;
  littleEndian: boolean;
  magic: "n+1" | "ni1";
  datatype: number;
  bitpix: number;
  dim: number[];
  pixdim: number[];
  voxOffset: number;
  qformCode: number;
  sformCode: number;
  dbName: string;
  descrip: string;
  auxFile: string;
  intentName: string;
  hasExtensions: boolean;
  extensions: NiftiExtensionInfo[];
  voxelBytes: number;
  voxelSha256: string;
}

export interface NiftiPhiFinding {
  field: "db_name" | "descrip" | "aux_file" | "intent_name" | "extension";
  byteOffset: number;
  byteLength: number;
  severity: Severity;
  maskedValue: string;
  detail: string;
}

export interface NiftiScanResult {
  header: NiftiHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: NiftiPhiFinding[];
}

export interface NiftiDeidentifyOptions {
  clearExtensions?: boolean;
  replacementDescrip?: string;
}

export interface NiftiDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findings: NiftiPhiFinding[];
  voxelSha256Before: string;
  voxelSha256After: string;
  voxelPayloadPreserved: boolean;
  clearedExtensions: number;
}

const NIFTI_HEADER_SIZE = 348;
const NIFTI_EXTENDER_OFFSET = 348;
const NIFTI_FIRST_EXT_OFFSET = 352;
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
  const copyLen = Math.min(encoded.length, Math.max(0, length - 1));
  target.set(encoded.subarray(0, copyLen), start);
}

function detectEndianness(
  bytes: Uint8Array,
): { littleEndian: boolean; magic: "n+1" | "ni1" } | null {
  if (bytes.byteLength < NIFTI_FIRST_EXT_OFFSET) return null;
  // Magic at 344..347 must be "n+1\0" or "ni1\0"
  const m0 = bytes[344];
  const m1 = bytes[345];
  const m2 = bytes[346];
  const m3 = bytes[347];
  let magic: "n+1" | "ni1" | null = null;
  if (m0 === 0x6e && m1 === 0x2b && m2 === 0x31 && m3 === 0x00) {
    magic = "n+1";
  } else if (m0 === 0x6e && m1 === 0x69 && m2 === 0x31 && m3 === 0x00) {
    magic = "ni1";
  }
  if (!magic) return null;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getInt32(0, true) === NIFTI_HEADER_SIZE) {
    return { littleEndian: true, magic };
  }
  if (view.getInt32(0, false) === NIFTI_HEADER_SIZE) {
    return { littleEndian: false, magic };
  }
  return null;
}

/**
 * Returns true when `bytes` begins with a valid NIfTI-1 (`sizeof_hdr === 348`) binary header
 * with magic `"n+1\\0"` or `"ni1\\0"` in either little-endian or big-endian byte order.
 */
export function isNifti1Bytes(bytes: Uint8Array): boolean {
  return detectEndianness(bytes) !== null;
}

/**
 * Parses a NIfTI-1 (`.nii` / `.hdr`) header, header extensions, geometry fields, and
 * exact SHA-256 checksum of the raw 3D/4D voxel payload starting at `vox_offset`.
 */
export function inspectNifti1(bytes: Uint8Array): NiftiHeaderInspectResult {
  const detected = detectEndianness(bytes);
  if (!detected) {
    throw new Error("Invalid NIfTI-1 header: expected sizeof_hdr=348 and magic 'n+1' or 'ni1'.");
  }
  const { littleEndian: le, magic } = detected;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const dim: number[] = [];
  for (let i = 0; i < 8; i++) {
    dim.push(view.getInt16(40 + i * 2, le));
  }
  const datatype = view.getInt16(70, le);
  const bitpix = view.getInt16(72, le);
  const dbName = decodeFixedAscii(bytes, 18, 18);

  const pixdim: number[] = [];
  for (let i = 0; i < 8; i++) {
    pixdim.push(Number(view.getFloat32(76 + i * 4, le).toFixed(4)));
  }

  const rawVoxOffset = Math.trunc(view.getFloat32(108, le));
  const voxOffset =
    magic === "n+1"
      ? Math.min(bytes.byteLength, Math.max(NIFTI_FIRST_EXT_OFFSET, rawVoxOffset))
      : Math.min(bytes.byteLength, Math.max(0, rawVoxOffset));

  const descrip = decodeFixedAscii(bytes, 148, 80);
  const auxFile = decodeFixedAscii(bytes, 228, 24);
  const qformCode = view.getInt16(252, le);
  const sformCode = view.getInt16(254, le);
  const intentName = decodeFixedAscii(bytes, 328, 16);

  const hasExtensions =
    bytes.byteLength > NIFTI_EXTENDER_OFFSET && bytes[NIFTI_EXTENDER_OFFSET] !== 0;
  const extensions: NiftiExtensionInfo[] = [];

  if (hasExtensions && voxOffset > NIFTI_FIRST_EXT_OFFSET) {
    let cursor = NIFTI_FIRST_EXT_OFFSET;
    while (cursor + 8 <= voxOffset && cursor + 8 <= bytes.byteLength) {
      const esize = view.getInt32(cursor, le);
      const ecode = view.getInt32(cursor + 4, le);
      if (esize < 16 || esize % 16 !== 0 || cursor + esize > voxOffset) {
        // Record opaque extension blob up to voxOffset if vendor header uses non-standard framing
        const rem = Math.max(8, Math.min(voxOffset, bytes.byteLength) - cursor);
        extensions.push({
          offset: cursor,
          esize: rem,
          ecode,
          preview: decodeFixedAscii(bytes, cursor + 8, rem - 8),
        });
        break;
      }
      extensions.push({
        offset: cursor,
        esize,
        ecode,
        preview: decodeFixedAscii(bytes, cursor + 8, esize - 8),
      });
      cursor += esize;
    }
  }

  const voxelSlice = magic === "n+1" ? bytes.subarray(voxOffset) : new Uint8Array(0);
  return {
    fileSize: bytes.byteLength,
    littleEndian: le,
    magic,
    datatype,
    bitpix,
    dim,
    pixdim,
    voxOffset,
    qformCode,
    sformCode,
    dbName,
    descrip,
    auxFile,
    intentName,
    hasExtensions,
    extensions,
    voxelBytes: voxelSlice.byteLength,
    voxelSha256: sha256HexBytes(voxelSlice),
  };
}

/**
 * Audits a NIfTI-1 binary neuroimaging buffer for identifying free-text header fields
 * (`db_name`, `descrip`, `aux_file`, `intent_name`) and embedded NIfTI header extensions.
 */
export function scanNifti1(bytes: Uint8Array): NiftiScanResult {
  const header = inspectNifti1(bytes);
  const findings: NiftiPhiFinding[] = [];

  if (header.dbName.length > 0) {
    findings.push({
      field: "db_name",
      byteOffset: 18,
      byteLength: 18,
      severity: "high",
      maskedValue: maskDicomValue(header.dbName),
      detail: "Legacy NIfTI db_name[18] often contains patient ID or study accession.",
    });
  }

  if (header.descrip.length > 0 && header.descrip !== CLEAN_DESCRIP_MARKER) {
    findings.push({
      field: "descrip",
      byteOffset: 148,
      byteLength: 80,
      severity: "high",
      maskedValue: maskDicomValue(header.descrip),
      detail:
        "NIfTI descrip[80] frequently stores DICOM StudyDescription, patient/operator names, or acquisition timestamps.",
    });
  }

  if (header.auxFile.length > 0) {
    findings.push({
      field: "aux_file",
      byteOffset: 228,
      byteLength: 24,
      severity: "medium",
      maskedValue: maskDicomValue(header.auxFile),
      detail: "NIfTI aux_file[24] contains non-empty auxiliary file reference.",
    });
  }

  if (header.intentName.length > 0) {
    findings.push({
      field: "intent_name",
      byteOffset: 328,
      byteLength: 16,
      severity: "low",
      maskedValue: maskDicomValue(header.intentName),
      detail: "NIfTI intent_name[16] carries non-empty operator/experiment tag.",
    });
  }

  if (header.hasExtensions && header.voxOffset > NIFTI_FIRST_EXT_OFFSET) {
    if (header.extensions.length > 0) {
      for (const ext of header.extensions) {
        findings.push({
          field: "extension",
          byteOffset: ext.offset,
          byteLength: ext.esize,
          severity: "critical",
          maskedValue: ext.preview
            ? maskDicomValue(ext.preview)
            : `<ecode=${ext.ecode}, ${ext.esize}B>`,
          detail:
            "NIfTI header extension (offset 352..vox_offset) can embed full DICOM XML / AFNI / BIDS PHI sidecar blocks.",
        });
      }
    } else {
      findings.push({
        field: "extension",
        byteOffset: NIFTI_EXTENDER_OFFSET,
        byteLength: header.voxOffset - NIFTI_EXTENDER_OFFSET,
        severity: "high",
        maskedValue: `<${header.voxOffset - NIFTI_FIRST_EXT_OFFSET}B>`,
        detail: "Non-zero NIfTI extension flag at byte 348.",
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

/**
 * Scrubs identifying text metadata (`db_name`, `descrip`, `aux_file`, `intent_name`) and
 * header extensions from a NIfTI-1 buffer while keeping spatial geometry (`dim`, `pixdim`, `qform`/`sform`, `vox_offset`)
 * and 100% of raw 3D/4D voxel payload bytes untouched (verified via SHA-256).
 */
export function deidentifyNifti1(
  bytes: Uint8Array,
  options: NiftiDeidentifyOptions = {},
): NiftiDeidentifyResult {
  const before = scanNifti1(bytes);
  const out = new Uint8Array(bytes);

  const replacementDescrip = options.replacementDescrip ?? CLEAN_DESCRIP_MARKER;
  const clearExtensions = options.clearExtensions ?? true;

  writeFixedAscii(out, 18, 18, "");
  writeFixedAscii(out, 148, 80, replacementDescrip);
  writeFixedAscii(out, 228, 24, "");
  writeFixedAscii(out, 328, 16, "");

  let clearedExtensions = 0;
  if (clearExtensions && before.header.voxOffset >= NIFTI_FIRST_EXT_OFFSET) {
    clearedExtensions = before.header.extensions.length || (before.header.hasExtensions ? 1 : 0);
    out.fill(0, NIFTI_EXTENDER_OFFSET, before.header.voxOffset);
  }

  const after = scanNifti1(out);
  return {
    outputBytes: out,
    fileSize: out.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    findings: before.findings,
    voxelSha256Before: before.header.voxelSha256,
    voxelSha256After: after.header.voxelSha256,
    voxelPayloadPreserved: before.header.voxelSha256 === after.header.voxelSha256,
    clearedExtensions,
  };
}

/**
 * Builds a synthetic 3D brain MRI NIfTI-1 (`.nii`) binary fixture containing identifying
 * `db_name`, `descrip`, `aux_file`, `intent_name`, a 32-byte ASCII extension block with PHI,
 * valid spatial geometry (`dim`, `pixdim`, `sform`), and 64 bytes of deterministic `INT16` voxels.
 */
export function buildSampleNifti1Bytes(): Uint8Array {
  const voxOffset = 384; // 348 header + 4 extender + 32 extension
  const voxelByteLen = 64; // 4 * 4 * 2 * 2 bytes (INT16)
  const buf = new Uint8Array(voxOffset + voxelByteLen);
  const view = new DataView(buf.buffer);

  view.setInt32(0, NIFTI_HEADER_SIZE, true); // sizeof_hdr = 348
  writeFixedAscii(buf, 18, 18, "SUBJ-88412-VANCE"); // db_name[18]

  // dim[8]: 3D volume 4x4x2
  view.setInt16(40, 3, true);
  view.setInt16(42, 4, true);
  view.setInt16(44, 4, true);
  view.setInt16(46, 2, true);
  for (let i = 4; i < 8; i++) view.setInt16(40 + i * 2, 1, true);

  view.setInt16(70, 4, true); // datatype = INT16
  view.setInt16(72, 16, true); // bitpix = 16

  // pixdim[8]
  view.setFloat32(76, 1.0, true);
  view.setFloat32(80, 1.0, true);
  view.setFloat32(84, 1.0, true);
  view.setFloat32(88, 1.5, true);

  view.setFloat32(108, voxOffset, true); // vox_offset
  view.setFloat32(112, 1.0, true); // scl_slope

  writeFixedAscii(buf, 148, 80, "Patient=Eleanor Vance; MRN=88412; 2026-03-01T09:15; T1_MPRAGE");
  writeFixedAscii(buf, 228, 24, "vance_t1_raw.img");
  view.setInt16(252, 1, true); // qform_code
  view.setInt16(254, 1, true); // sform_code
  // srow_x, srow_y, srow_z
  view.setFloat32(280, -1.0, true);
  view.setFloat32(300, 1.0, true);
  view.setFloat32(320, 1.5, true);
  writeFixedAscii(buf, 328, 16, "Dr.E.Brooks");

  // magic "n+1\0" at 344..347
  buf[344] = 0x6e;
  buf[345] = 0x2b;
  buf[346] = 0x31;
  buf[347] = 0x00;

  // Extension flag at 348..351
  buf[348] = 1;
  // Extension block at 352..383: esize=32, ecode=6 (Comment)
  view.setInt32(352, 32, true);
  view.setInt32(356, 6, true);
  writeFixedAscii(buf, 360, 24, "SSN:123-45-6789 VANCE");

  // Deterministic INT16 voxel intensities at 384..447
  for (let i = 0; i < 32; i++) {
    view.setInt16(voxOffset + i * 2, (i * 137) % 2048, true);
  }

  return buf;
}
