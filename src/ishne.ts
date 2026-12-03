import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

const ISHNE_MAGIC = "ISHNE1.0";
const ISHNE_FIXED_HEADER_SIZE = 522;

const asciiDecoder = new TextDecoder("ascii", { fatal: false });
const asciiEncoder = new TextEncoder();

export interface IshneInspectResult {
  format: "ishne";
  magic: string;
  fileVersion: number;
  varLengthBlockSize: number;
  sampleSizeEcg: number;
  offsetVarLengthBlock: number;
  offsetEcgBlock: number;
  subjectFirstName: string;
  subjectLastName: string;
  subjectId: string;
  birthDate: string;
  recordDate: string;
  fileDate: string;
  startTime: string;
  nbLeads: number;
  samplingRateHz: number;
  recorder: string;
  proprietary: string;
  copyright: string;
  headerCrcValid: boolean;
  waveformBytes: number;
  waveformSha256: string;
}

export interface IshnePhiFinding {
  field: string;
  byteOffset: number;
  byteLength: number;
  severity: Severity;
  action: "redacted" | "date-shifted" | "device-retained";
  maskedValue: string;
  detail: string;
}

export interface IshneScanResult {
  header: IshneInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: IshnePhiFinding[];
}

export interface IshneDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface IshneDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  redactedFields: number;
  waveformPreserved: boolean;
  waveformSha256: string;
  findings: IshnePhiFinding[];
}

const SAFE_TEXT = [/^$/, /^anonymous$/i, /^anonymized$/i, /^\[redacted\]$/i, /^subj-redacted$/i];

function isSafeString(val: string): boolean {
  return SAFE_TEXT.some((re) => re.test(val.trim()));
}

function isSafeDate(day: number, month: number, year: number): boolean {
  if (year === 0 && month === 0 && day === 0) return true;
  return year === 1900 && month === 1 && day === 1;
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  const slice = bytes.subarray(offset, Math.min(bytes.byteLength, offset + length));
  return asciiDecoder.decode(slice).replace(/\0+$/g, "").trim();
}

function writeFixedAscii(buf: Uint8Array, offset: number, length: number, text: string): void {
  const encoded = asciiEncoder.encode(text);
  for (let i = 0; i < length; i += 1) {
    buf[offset + i] = i < encoded.length ? (encoded[i] ?? 0) : 0;
  }
}

function maskPreview(val: string): string {
  const trimmed = val.trim();
  if (trimmed.length <= 4) return "*".repeat(trimmed.length);
  return `${trimmed.slice(0, 2)}${"*".repeat(Math.min(10, trimmed.length - 4))}${trimmed.slice(-2)}`;
}

function formatTripletDate(view: DataView, offset: number): string {
  const day = view.getInt16(offset, true);
  const month = view.getInt16(offset + 2, true);
  const year = view.getInt16(offset + 4, true);
  if (year === 0 && month === 0 && day === 0) return "";
  return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

function writeTripletDate(view: DataView, offset: number, isoYmd: string): void {
  const m = isoYmd.match(/^(\d{4})(\d{2})(\d{2})$/);
  const year = m?.[1] ? Number.parseInt(m[1], 10) : 1900;
  const month = m?.[2] ? Number.parseInt(m[2], 10) : 1;
  const day = m?.[3] ? Number.parseInt(m[3], 10) : 1;
  view.setInt16(offset, day, true);
  view.setInt16(offset + 2, month, true);
  view.setInt16(offset + 4, year, true);
}

/**
 * Computes standard CRC-16-CCITT (0xFFFF initial, poly 0x1021) over ISHNE header block.
 */
export function computeIshneCrc16(bytes: Uint8Array): number {
  let crc = 0xffff;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    crc ^= (bytes[i] ?? 0) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc & 0xffff;
}

/**
 * Checks whether binary bytes represent an ISHNE 1.0 Holter ECG (.ecg) file.
 */
export function isIshneBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < ISHNE_FIXED_HEADER_SIZE) return false;
  return asciiDecoder.decode(bytes.subarray(0, 8)) === ISHNE_MAGIC;
}

/**
 * Parses ISHNE 1.0 fixed header demographics, acquisition metadata, CRC status, and trailing waveform SHA-256.
 */
export function inspectIshne(bytes: Uint8Array): IshneInspectResult {
  if (!isIshneBytes(bytes)) {
    throw new Error(
      "Invalid ISHNE 1.0 Holter ECG payload (expected ISHNE1.0 magic & >= 522 bytes).",
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const storedCrc = view.getUint16(8, true);
  const varLengthBlockSize = Math.max(0, view.getInt32(10, true));
  const sampleSizeEcg = view.getInt32(14, true);
  const offsetVarLengthBlock = view.getInt32(18, true);
  const offsetEcgBlock = Math.max(ISHNE_FIXED_HEADER_SIZE, view.getInt32(22, true));
  const fileVersion = view.getInt16(26, true);

  const hdrEnd = Math.min(bytes.byteLength, ISHNE_FIXED_HEADER_SIZE + varLengthBlockSize);
  const computedCrc = computeIshneCrc16(bytes.subarray(10, hdrEnd));

  const startHour = view.getInt16(150, true);
  const startMin = view.getInt16(152, true);
  const startSec = view.getInt16(154, true);

  const waveformStart = Math.min(bytes.byteLength, offsetEcgBlock);
  const waveformBytes = bytes.byteLength - waveformStart;

  return {
    format: "ishne",
    magic: ISHNE_MAGIC,
    fileVersion,
    varLengthBlockSize,
    sampleSizeEcg,
    offsetVarLengthBlock,
    offsetEcgBlock,
    subjectFirstName: readAscii(bytes, 28, 40),
    subjectLastName: readAscii(bytes, 68, 40),
    subjectId: readAscii(bytes, 108, 20),
    birthDate: formatTripletDate(view, 132),
    recordDate: formatTripletDate(view, 138),
    fileDate: formatTripletDate(view, 144),
    startTime: `${String(startHour).padStart(2, "0")}:${String(startMin).padStart(2, "0")}:${String(startSec).padStart(2, "0")}`,
    nbLeads: view.getInt16(156, true),
    samplingRateHz: view.getInt16(272, true),
    recorder: readAscii(bytes, 232, 40),
    proprietary: readAscii(bytes, 274, 80),
    copyright: readAscii(bytes, 354, 80),
    headerCrcValid: storedCrc === computedCrc,
    waveformBytes,
    waveformSha256: sha256HexBytes(bytes.subarray(waveformStart)),
  };
}

/**
 * Audits ISHNE 1.0 binary Holter ECG fixed header for direct PHI, dates, and clinic/recorder metadata.
 */
export function scanIshne(bytes: Uint8Array, profile: DicomProfile = "basic"): IshneScanResult {
  const header = inspectIshne(bytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const findings: IshnePhiFinding[] = [];

  if (header.subjectFirstName && !isSafeString(header.subjectFirstName)) {
    findings.push({
      field: "Subject_First_Name",
      byteOffset: 28,
      byteLength: 40,
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.subjectFirstName),
      detail: "Patient first name in ISHNE fixed header",
    });
  }
  if (header.subjectLastName && !isSafeString(header.subjectLastName)) {
    findings.push({
      field: "Subject_Last_Name",
      byteOffset: 68,
      byteLength: 40,
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.subjectLastName),
      detail: "Patient last name in ISHNE fixed header",
    });
  }
  if (header.subjectId && !isSafeString(header.subjectId)) {
    findings.push({
      field: "Subject_ID",
      byteOffset: 108,
      byteLength: 20,
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.subjectId),
      detail: "Patient ID / MRN in ISHNE fixed header",
    });
  }

  for (const [label, offset, sev] of [
    ["Birth_Date", 132, "critical"],
    ["Record_Date", 138, "high"],
    ["File_Date", 144, "medium"],
  ] as const) {
    const day = view.getInt16(offset, true);
    const month = view.getInt16(offset + 2, true);
    const year = view.getInt16(offset + 4, true);
    if (!isSafeDate(day, month, year)) {
      findings.push({
        field: label,
        byteOffset: offset,
        byteLength: 6,
        severity: sev,
        action: "date-shifted",
        maskedValue: formatTripletDate(view, offset),
        detail: `${label} triplet in ISHNE binary header`,
      });
    }
  }

  if (profile !== "retain-device") {
    for (const [label, offset, len, val] of [
      ["Recorder", 232, 40, header.recorder],
      ["Proprietary", 274, 80, header.proprietary],
      ["Copyright", 354, 80, header.copyright],
    ] as const) {
      if (val && !isSafeString(val)) {
        findings.push({
          field: label,
          byteOffset: offset,
          byteLength: len,
          severity: "medium",
          action: "redacted",
          maskedValue: maskPreview(val),
          detail: `${label} device/clinic text in ISHNE header`,
        });
      }
    }
  }

  const pseudo = findings.map((f, idx) => ({
    tag: `0000${String(idx).padStart(4, "0")}`,
    name: f.field,
    vr: "LO",
    severity: f.severity,
    action: f.action === "device-retained" ? ("kept" as const) : f.action,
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
 * De-identifies an ISHNE 1.0 Holter ECG binary file in-place (on copy), updates header CRC-16, and preserves waveforms bit-for-bit.
 */
export function deidentifyIshne(
  bytes: Uint8Array,
  options: IshneDeidentifyOptions = {},
): IshneDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-ishne-secret";
  const before = scanIshne(bytes, profile);
  const out = new Uint8Array(bytes);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);

  const shiftKey = before.header.subjectId || before.header.subjectLastName || "ishne-subject";
  const shiftDays = deriveDicomShiftDays(shiftKey, secret);
  let redactedFields = 0;

  if (before.header.subjectFirstName && !isSafeString(before.header.subjectFirstName)) {
    writeFixedAscii(out, 28, 40, "ANONYMOUS");
    redactedFields += 1;
  }
  if (before.header.subjectLastName && !isSafeString(before.header.subjectLastName)) {
    writeFixedAscii(out, 68, 40, "[REDACTED]");
    redactedFields += 1;
  }
  if (before.header.subjectId && !isSafeString(before.header.subjectId)) {
    writeFixedAscii(out, 108, 20, "SUBJ-REDACTED");
    redactedFields += 1;
  }

  for (const offset of [132, 138, 144]) {
    const day = view.getInt16(offset, true);
    const month = view.getInt16(offset + 2, true);
    const year = view.getInt16(offset + 4, true);
    if (!isSafeDate(day, month, year)) {
      const compact = `${String(year).padStart(4, "0")}${String(month).padStart(2, "0")}${String(day).padStart(2, "0")}`;
      const nextYmd =
        profile === "retain-dates-shifted" ? shiftDicomDate(compact, shiftDays) : "19000101";
      writeTripletDate(view, offset, nextYmd);
      redactedFields += 1;
    }
  }

  if (profile !== "retain-device") {
    for (const [offset, len, val] of [
      [232, 40, before.header.recorder],
      [274, 80, before.header.proprietary],
      [354, 80, before.header.copyright],
    ] as const) {
      if (val && !isSafeString(val)) {
        writeFixedAscii(out, offset, len, "[REDACTED]");
        redactedFields += 1;
      }
    }
  }

  // Recompute CRC-16-CCITT over fixed header + variable block
  const hdrEnd = Math.min(
    out.byteLength,
    ISHNE_FIXED_HEADER_SIZE + Math.max(0, before.header.varLengthBlockSize),
  );
  const newCrc = computeIshneCrc16(out.subarray(10, hdrEnd));
  view.setUint16(8, newCrc, true);

  const after = scanIshne(out, profile);
  const waveformPreserved =
    before.header.waveformBytes === after.header.waveformBytes &&
    before.header.waveformSha256 === after.header.waveformSha256;

  return {
    outputBytes: out,
    fileSize: out.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    redactedFields,
    waveformPreserved,
    waveformSha256: after.header.waveformSha256,
    findings: before.findings,
  };
}

/**
 * Generates a realistic synthetic ISHNE 1.0 Holter ECG binary buffer with embedded PHI & multi-lead waveforms.
 */
export function buildSampleIshneBytes(): Uint8Array {
  const sampleCount = 64;
  const totalBytes = ISHNE_FIXED_HEADER_SIZE + sampleCount * 2;
  const buf = new Uint8Array(totalBytes);
  const view = new DataView(buf.buffer);

  writeFixedAscii(buf, 0, 8, ISHNE_MAGIC);
  view.setInt32(10, 0, true); // Var_length_block_size
  view.setInt32(14, sampleCount, true); // Sample_Size_ECG
  view.setInt32(18, ISHNE_FIXED_HEADER_SIZE, true); // Offset_var_length_block
  view.setInt32(22, ISHNE_FIXED_HEADER_SIZE, true); // Offset_ECG_block
  view.setInt16(26, 1, true); // File_Version
  writeFixedAscii(buf, 28, 40, "Elena");
  writeFixedAscii(buf, 68, 40, "Vance");
  writeFixedAscii(buf, 108, 20, "HOLTER-MRN-193402");
  view.setInt16(128, 2, true); // Female
  view.setInt16(130, 1, true); // Race
  writeTripletDate(view, 132, "19340512"); // Birth_Date
  writeTripletDate(view, 138, "20250314"); // Record_Date
  writeTripletDate(view, 144, "20250315"); // File_Date
  view.setInt16(150, 9, true);
  view.setInt16(152, 15, true);
  view.setInt16(154, 0, true);
  view.setInt16(156, 3, true); // nbLeads = 3
  view.setInt16(158, 5, true); // Lead I
  view.setInt16(160, 6, true); // Lead II
  view.setInt16(162, 1, true); // Lead V1
  view.setInt16(206, 5000, true); // 5000 nV resolution
  writeFixedAscii(buf, 232, 40, "Mortara H12+ SN-7741");
  view.setInt16(272, 200, true); // 200 Hz Sampling_Rate
  writeFixedAscii(buf, 274, 80, "Dr. Marcus Bell — Nordic Cardiac Clinic");
  writeFixedAscii(buf, 354, 80, "Nordic University Hospital Cardiology");

  // Deterministic synthetic ECG int16 samples
  for (let i = 0; i < sampleCount; i += 1) {
    const val = Math.round(Math.sin((i / sampleCount) * Math.PI * 6) * 450);
    view.setInt16(ISHNE_FIXED_HEADER_SIZE + i * 2, val, true);
  }

  const crc = computeIshneCrc16(buf.subarray(10, ISHNE_FIXED_HEADER_SIZE));
  view.setUint16(8, crc, true);
  return buf;
}
