import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

export type EdfFormatVariant = "EDF" | "EDF+" | "BDF";

export interface EdfHeaderInspectResult {
  format: EdfFormatVariant;
  version: string;
  patientId: string;
  recordingId: string;
  startDate: string;
  startTime: string;
  headerBytes: number;
  reserved: string;
  numDataRecords: number;
  recordDurationSec: number;
  numSignals: number;
  signalLabels: string[];
  dataPayloadBytes: number;
  signalSha256: string;
}

export interface EdfPhiFinding {
  region: "patient-id" | "recording-id" | "start-date" | "start-time";
  key: string;
  byteOffset: number;
  byteLength: number;
  severity: Severity;
  action: "anonymized" | "date-shifted" | "device-retained";
  maskedValue: string;
  detail: string;
}

export interface EdfScanResult {
  header: EdfHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: EdfPhiFinding[];
}

export interface EdfDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface EdfDeidentifyResult {
  outputBytes: Uint8Array;
  format: EdfFormatVariant;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findings: EdfPhiFinding[];
  signalSha256Before: string;
  signalSha256After: string;
  signalPayloadPreserved: boolean;
}

const EDF_MAIN_HEADER_BYTES = 256;
const MONTHS_UPPER = [
  "JAN",
  "FEB",
  "MAR",
  "APR",
  "MAY",
  "JUN",
  "JUL",
  "AUG",
  "SEP",
  "OCT",
  "NOV",
  "DEC",
] as const;

const latinDecoder = new TextDecoder("latin1");
const asciiEncoder = new TextEncoder();

function readAsciiField(bytes: Uint8Array, offset: number, length: number): string {
  return latinDecoder.decode(bytes.subarray(offset, offset + length)).trim();
}

function writeFixedAsciiField(
  target: Uint8Array,
  offset: number,
  length: number,
  value: string,
): void {
  target.fill(0x20, offset, offset + length);
  const encoded = asciiEncoder.encode(value);
  target.set(encoded.subarray(0, length), offset);
}

function formatDdMmmYyyyFromDicom(dicomDate: string): string {
  const year = dicomDate.slice(0, 4);
  const monthIdx = Number.parseInt(dicomDate.slice(4, 6), 10) - 1;
  const day = dicomDate.slice(6, 8);
  const mmm = MONTHS_UPPER[monthIdx] ?? "JAN";
  return `${day}-${mmm}-${year}`;
}

function parseEdfLongDateToDicom(token: string): string | null {
  const match = token.trim().match(/^(\d{2})-([A-Za-z]{3})-(\d{4})$/);
  if (!match?.[1] || !match[2] || !match[3]) return null;
  const monthIdx = MONTHS_UPPER.indexOf(match[2].toUpperCase() as (typeof MONTHS_UPPER)[number]);
  if (monthIdx === -1) return null;
  const mm = String(monthIdx + 1).padStart(2, "0");
  return `${match[3]}${mm}${match[1]}`;
}

function parseEdfShortDateToDicom(shortDate: string): string | null {
  const match = shortDate.trim().match(/^(\d{2})\.(\d{2})\.(\d{2})$/);
  if (!match?.[1] || !match[2] || !match[3]) return null;
  const yy = Number.parseInt(match[3], 10);
  // EDF specification 2-digit year pivot: 1985..2084
  const fullYear = yy >= 85 ? 1900 + yy : 2000 + yy;
  return `${fullYear}${match[2]}${match[1]}`;
}

function formatDicomToEdfShortDate(dicomDate: string): string {
  const yy = dicomDate.slice(2, 4);
  const mm = dicomDate.slice(4, 6);
  const dd = dicomDate.slice(6, 8);
  return `${dd}.${mm}.${yy}`;
}

function parseRecordingSubfields(recordingId: string): {
  dateToken: string;
  adminToken: string;
  techToken: string;
  equipmentToken: string;
} {
  const tokens = recordingId.trim().split(/\s+/).filter(Boolean);
  if (tokens[0]?.toLowerCase() === "startdate") {
    return {
      dateToken: tokens[1] ?? "X",
      adminToken: tokens[2] ?? "X",
      techToken: tokens[3] ?? "X",
      equipmentToken: tokens.slice(4).join("_") || "X",
    };
  }
  return {
    dateToken: "X",
    adminToken: tokens[0] ?? "X",
    techToken: tokens[1] ?? "X",
    equipmentToken: tokens.slice(2).join("_") || "X",
  };
}

function isAnonymizedPatientId(patientId: string): boolean {
  const trimmed = patientId.trim();
  return !trimmed || trimmed === "X" || /^X(\s+X){1,3}$/.test(trimmed);
}

function isCompliantRecordingId(recordingId: string, profile: DicomProfile): boolean {
  const trimmed = recordingId.trim();
  if (!trimmed) return true;
  const tokens = trimmed.split(/\s+/);
  if (tokens[0] !== "Startdate" || tokens.length !== 5) return false;
  const [, dateTok, adminTok, techTok, equipTok] = tokens;
  if (adminTok !== "X" || techTok !== "X") return false;
  if (profile === "retain-dates-shifted") {
    const validDate = dateTok === "X" || /^\d{2}-[A-Z]{3}-\d{4}$/.test(dateTok ?? "");
    return validDate && equipTok === "X";
  }
  if (profile === "retain-device") {
    return dateTok === "X";
  }
  return dateTok === "X" && equipTok === "X";
}

/**
 * Checks whether a buffer is a valid EDF, EDF+, or 24-bit BDF physiological signal file.
 */
export function isEdfBytes(bytes: Uint8Array): boolean {
  if (bytes.length < EDF_MAIN_HEADER_BYTES) return false;
  const isEdfVersion = latinDecoder.decode(bytes.subarray(0, 8)) === "0       ";
  const isBdfVersion = bytes[0] === 0xff && latinDecoder.decode(bytes.subarray(1, 8)) === "BIOSEMI";
  if (!isEdfVersion && !isBdfVersion) return false;

  const headerBytesStr = readAsciiField(bytes, 184, 8);
  const numSignalsStr = readAsciiField(bytes, 252, 4);
  if (!/^\d+$/.test(headerBytesStr) || !/^\d+$/.test(numSignalsStr)) return false;

  const headerBytes = Number.parseInt(headerBytesStr, 10);
  const numSignals = Number.parseInt(numSignalsStr, 10);
  if (headerBytes !== EDF_MAIN_HEADER_BYTES + numSignals * 256) return false;
  return bytes.length >= headerBytes;
}

/**
 * Parses the fixed 256-byte EDF/EDF+/BDF header and per-signal labels without decoding waveforms.
 */
export function inspectEdf(bytes: Uint8Array): EdfHeaderInspectResult {
  if (!isEdfBytes(bytes)) {
    throw new Error("Invalid EDF/EDF+/BDF binary header");
  }
  const isBdf = bytes[0] === 0xff;
  const version = isBdf ? "BIOSEMI" : readAsciiField(bytes, 0, 8);
  const patientId = readAsciiField(bytes, 8, 80);
  const recordingId = readAsciiField(bytes, 88, 80);
  const startDate = readAsciiField(bytes, 168, 8);
  const startTime = readAsciiField(bytes, 176, 8);
  const headerBytes = Number.parseInt(readAsciiField(bytes, 184, 8), 10);
  const reserved = readAsciiField(bytes, 192, 44);
  const numDataRecords = Number.parseInt(readAsciiField(bytes, 236, 8), 10) || 0;
  const recordDurationSec = Number.parseFloat(readAsciiField(bytes, 244, 8)) || 0;
  const numSignals = Number.parseInt(readAsciiField(bytes, 252, 4), 10);

  const signalLabels: string[] = [];
  for (let i = 0; i < numSignals; i++) {
    signalLabels.push(readAsciiField(bytes, EDF_MAIN_HEADER_BYTES + i * 16, 16));
  }

  const format: EdfFormatVariant = isBdf
    ? "BDF"
    : reserved.toUpperCase().startsWith("EDF+")
      ? "EDF+"
      : "EDF";

  return {
    format,
    version,
    patientId,
    recordingId,
    startDate,
    startTime,
    headerBytes,
    reserved,
    numDataRecords,
    recordDurationSec,
    numSignals,
    signalLabels,
    dataPayloadBytes: Math.max(0, bytes.length - headerBytes),
    signalSha256: sha256HexBytes(bytes.subarray(EDF_MAIN_HEADER_BYTES)),
  };
}

/**
 * Audits an EDF/EDF+/BDF binary header for unredacted patient, staff, device, and timestamp PHI.
 */
export function scanEdf(bytes: Uint8Array, profile: DicomProfile = "basic"): EdfScanResult {
  const header = inspectEdf(bytes);
  const findings: EdfPhiFinding[] = [];

  if (!isAnonymizedPatientId(header.patientId)) {
    findings.push({
      region: "patient-id",
      key: "PatientIdentification",
      byteOffset: 8,
      byteLength: 80,
      severity: "critical",
      action: "anonymized",
      maskedValue: maskDicomValue(header.patientId),
      detail: "80-byte EDF local patient identification contains unmasked code, DOB, or name.",
    });
  }

  if (!isCompliantRecordingId(header.recordingId, profile)) {
    findings.push({
      region: "recording-id",
      key: "RecordingIdentification",
      byteOffset: 88,
      byteLength: 80,
      severity: "high",
      action:
        profile === "retain-dates-shifted"
          ? "date-shifted"
          : profile === "retain-device"
            ? "device-retained"
            : "anonymized",
      maskedValue: maskDicomValue(header.recordingId),
      detail:
        "80-byte EDF recording identification contains unmasked date, admin ID, technician, or device.",
    });
  }

  if (profile !== "retain-dates-shifted" && header.startDate && header.startDate !== "01.01.85") {
    findings.push({
      region: "start-date",
      key: "StartDate",
      byteOffset: 168,
      byteLength: 8,
      severity: "high",
      action: "anonymized",
      maskedValue: maskDicomValue(header.startDate),
      detail: `Recording startDate '${header.startDate}' requires neutralization to 01.01.85 under ${profile}.`,
    });
  }

  if (profile === "basic" && header.startTime && header.startTime !== "00.00.00") {
    findings.push({
      region: "start-time",
      key: "StartTime",
      byteOffset: 176,
      byteLength: 8,
      severity: "low",
      action: "anonymized",
      maskedValue: maskDicomValue(header.startTime),
      detail: "Recording startTime present under strict basic confidentiality profile.",
    });
  }

  const { score, grade } = computeScanScore(findings);
  return {
    header,
    score,
    grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * Rewrites fixed-width PHI header fields (bytes 8..184) in an EDF/EDF+/BDF file while preserving
 * signal headers and raw waveform records from byte 256 onward bit-for-bit.
 */
export function deidentifyEdf(
  bytes: Uint8Array,
  options: EdfDeidentifyOptions = {},
): EdfDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-edf-key";
  const before = scanEdf(bytes, profile);
  const out = new Uint8Array(bytes);

  const subjectKey = before.header.patientId || before.header.recordingId || "edf-subject";
  const shiftDays = deriveDicomShiftDays(secret, subjectKey);

  writeFixedAsciiField(out, 8, 80, "X X X X");

  const recParts = parseRecordingSubfields(before.header.recordingId);
  if (profile === "retain-dates-shifted") {
    const parsedLong = parseEdfLongDateToDicom(recParts.dateToken);
    const shiftedLong = parsedLong
      ? formatDdMmmYyyyFromDicom(shiftDicomDate(parsedLong, shiftDays))
      : "X";
    writeFixedAsciiField(out, 88, 80, `Startdate ${shiftedLong} X X X`);

    const parsedShort = parseEdfShortDateToDicom(before.header.startDate);
    if (parsedShort) {
      writeFixedAsciiField(
        out,
        168,
        8,
        formatDicomToEdfShortDate(shiftDicomDate(parsedShort, shiftDays)),
      );
    }
  } else if (profile === "retain-device") {
    const safeEquip = recParts.equipmentToken.slice(0, 60) || "X";
    writeFixedAsciiField(out, 88, 80, `Startdate X X X ${safeEquip}`);
    writeFixedAsciiField(out, 168, 8, "01.01.85");
    writeFixedAsciiField(out, 176, 8, "00.00.00");
  } else {
    writeFixedAsciiField(out, 88, 80, "Startdate X X X X");
    writeFixedAsciiField(out, 168, 8, "01.01.85");
    writeFixedAsciiField(out, 176, 8, "00.00.00");
  }

  const after = scanEdf(out, profile);
  return {
    outputBytes: out,
    format: before.header.format,
    fileSize: out.length,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    findings: before.findings,
    signalSha256Before: before.header.signalSha256,
    signalSha256After: after.header.signalSha256,
    signalPayloadPreserved: before.header.signalSha256 === after.header.signalSha256,
  };
}

/**
 * Builds a valid synthetic 2-channel EDF+C clinical EEG/ECG recording with realistic PHI headers.
 */
export function buildSampleEdfBytes(): Uint8Array {
  const numSignals = 2;
  const samplesPerChannel = 4;
  const headerBytes = EDF_MAIN_HEADER_BYTES + numSignals * 256;
  const totalBytes = headerBytes + numSignals * samplesPerChannel * 2;
  const buf = new Uint8Array(totalBytes);
  buf.fill(0x20);

  writeFixedAsciiField(buf, 0, 8, "0");
  writeFixedAsciiField(buf, 8, 80, "MCH-88421 F 14-MAY-1982 Nguyen_Thi_Lan");
  writeFixedAsciiField(buf, 88, 80, "Startdate 18-NOV-2025 PSG-9912 Dr_Tran NihonKohden_EEG1200");
  writeFixedAsciiField(buf, 168, 8, "18.11.25");
  writeFixedAsciiField(buf, 176, 8, "22.45.10");
  writeFixedAsciiField(buf, 184, 8, String(headerBytes));
  writeFixedAsciiField(buf, 192, 44, "EDF+C");
  writeFixedAsciiField(buf, 236, 8, "1");
  writeFixedAsciiField(buf, 244, 8, "1");
  writeFixedAsciiField(buf, 252, 4, String(numSignals));

  const perSignal = [
    {
      label: "EEG Fp1-Ref",
      transducer: "AgAgCl cup",
      dim: "uV",
      pmin: "-500",
      pmax: "500",
      dmin: "-32768",
      dmax: "32767",
      prefilter: "HP:0.5Hz LP:70Hz",
    },
    {
      label: "ECG II",
      transducer: "Lead II patch",
      dim: "mV",
      pmin: "-5",
      pmax: "5",
      dmin: "-32768",
      dmax: "32767",
      prefilter: "Notch:50Hz",
    },
  ];

  const writeSignalArray = (
    baseOffset: number,
    fieldLen: number,
    picker: (s: (typeof perSignal)[number]) => string,
  ) => {
    for (let i = 0; i < numSignals; i++) {
      const s = perSignal[i];
      if (s) writeFixedAsciiField(buf, baseOffset + i * fieldLen, fieldLen, picker(s));
    }
  };

  let cursor = EDF_MAIN_HEADER_BYTES;
  writeSignalArray(cursor, 16, (s) => s.label);
  cursor += numSignals * 16;
  writeSignalArray(cursor, 80, (s) => s.transducer);
  cursor += numSignals * 80;
  writeSignalArray(cursor, 8, (s) => s.dim);
  cursor += numSignals * 8;
  writeSignalArray(cursor, 8, (s) => s.pmin);
  cursor += numSignals * 8;
  writeSignalArray(cursor, 8, (s) => s.pmax);
  cursor += numSignals * 8;
  writeSignalArray(cursor, 8, (s) => s.dmin);
  cursor += numSignals * 8;
  writeSignalArray(cursor, 8, (s) => s.dmax);
  cursor += numSignals * 8;
  writeSignalArray(cursor, 80, (s) => s.prefilter);
  cursor += numSignals * 80;
  writeSignalArray(cursor, 8, () => String(samplesPerChannel));

  const view = new DataView(buf.buffer);
  for (let i = 0; i < numSignals * samplesPerChannel; i++) {
    view.setInt16(headerBytes + i * 2, (i - 3) * 120, true);
  }
  return buf;
}
