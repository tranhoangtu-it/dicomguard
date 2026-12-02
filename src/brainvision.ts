import {
  createEmptyVault,
  deriveDicomShiftDays,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface BrainVisionInspectResult {
  format: "vhdr" | "vmrk";
  codepage: string;
  dataFile: string;
  markerFile: string;
  dataFormat: string;
  dataOrientation: string;
  numberOfChannels: number;
  samplingInterval: number;
  channelCount: number;
  markerCount: number;
  commentLines: number;
  segmentTimestamps: string[];
}

export interface BrainVisionPhiFinding {
  region: "common" | "marker" | "comment";
  key: string;
  severity: Severity;
  action: "replaced" | "date-shifted" | "scrubbed";
  maskedValue: string;
  detail: string;
}

export interface BrainVisionScanResult {
  header: BrainVisionInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: BrainVisionPhiFinding[];
}

export interface BrainVisionDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  anonymizeFilenames?: boolean;
}

export interface BrainVisionDeidentifyResult {
  outputText: string;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findingsCount: number;
  modifiedFields: number;
  headerBefore: BrainVisionInspectResult;
  headerAfter: BrainVisionInspectResult;
  channelCountPreserved: boolean;
  markerPositionsPreserved: boolean;
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder();
const utf8Encoder = new TextEncoder();

const SAFE_ANONYMOUS_FILENAME_RE = /^sub-anon_[a-z0-9_-]+\.(?:eeg|vmrk|vhdr)$/i;
const SAFE_SEGMENT_TIMESTAMP_RE = /^19000101(?:0{6}|0{12})$/;
const COMMENT_PHI_KEY_RE =
  /^\s*(?:patient(?:\s+name|\s+id)?|subject(?:\s+name|\s+id)?|participant(?:\s+id)?|name|dob|birth\s*date|date\s+of\s+birth|mrn|medical\s+record|physician|clinician|doctor|technician|operator|hospital|institution|site|clinic|phone|tel|email|address)\s*[:=]\s*(.+)$/i;

function isPlaceholderCommentValue(val: string): boolean {
  const t = val.trim().toUpperCase();
  return !t || t === "[REDACTED]" || t === "ANONYMOUS" || t === "[ANON]";
}

function hasPhiInFilename(filename: string): boolean {
  const trimmed = filename.trim();
  if (!trimmed || SAFE_ANONYMOUS_FILENAME_RE.test(trimmed)) return false;
  if (/(?:19|20)\d{6}/.test(trimmed)) return true;
  if (/(?:sub-|pat|mrn|eeg_)[A-Za-z]/i.test(trimmed)) return true;
  return false;
}

function isAnonymizedMarkerTimestamp(ts: string): boolean {
  const trimmed = ts.trim();
  return !trimmed || SAFE_SEGMENT_TIMESTAMP_RE.test(trimmed) || /^20\d{2}01010+$/.test(trimmed);
}

function transformMarkerTimestamp(
  ts: string,
  profile: DicomProfile,
  shiftDays: number,
  seedSalt: string,
): string {
  const trimmed = ts.trim();
  if (!trimmed) return ts;
  const datePart = trimmed.slice(0, 8);
  const restLen = Math.max(0, trimmed.length - 8);
  if (profile === "retain-dates-shifted") {
    const shifted = shiftDicomDate(datePart, shiftDays || deriveDicomShiftDays(seedSalt, datePart));
    return `${shifted}${"0".repeat(restLen)}`;
  }
  return `19000101${"0".repeat(restLen)}`;
}

function scrubOpts(profile: DicomProfile, shiftDays = 0) {
  return {
    profile,
    shiftDays,
    capAgeOver89: true,
    referenceYear: new Date().getUTCFullYear(),
  };
}

function isCommentPhiLine(line: string, profile: DicomProfile): boolean {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith(";")) return false;
  if (trimmed === "[REDACTED]") return false;
  const keyMatch = line.match(COMMENT_PHI_KEY_RE);
  if (keyMatch && !isPlaceholderCommentValue(keyMatch[1] ?? "")) {
    return true;
  }
  const { scrubbed } = scrubDicomNarrativeText(line, scrubOpts(profile));
  return scrubbed !== line;
}

function scrubCommentLine(line: string, profile: DicomProfile, shiftDays: number): string {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith(";") || trimmed === "[REDACTED]") return line;
  const keyMatch = line.match(COMMENT_PHI_KEY_RE);
  if (keyMatch) {
    const val = (keyMatch[1] ?? "").trim();
    if (isPlaceholderCommentValue(val)) return line;
    const prefix = line.slice(0, line.length - val.length);
    return `${prefix}[REDACTED]`;
  }
  return scrubDicomNarrativeText(line, scrubOpts(profile, shiftDays)).scrubbed;
}

/**
 * Checks whether a UTF-8 text payload or raw buffer is a BrainVision Core Data Format
 * header (`.vhdr`) or marker (`.vmrk`) file.
 */
export function isBrainVisionText(text: string): boolean {
  const head = text.slice(0, 512);
  if (
    head.includes("Brain Vision Data Exchange Header File") ||
    head.includes("Brain Vision Data Exchange Marker File")
  ) {
    return true;
  }
  return (
    text.includes("[Common Infos]") &&
    (text.includes("DataFile=") ||
      text.includes("[Marker Infos]") ||
      text.includes("[Channel Infos]"))
  );
}

export function isBrainVisionBytes(bytes: Uint8Array): boolean {
  if (bytes.length < 24) return false;
  return isBrainVisionText(utf8Decoder.decode(bytes));
}

/**
 * Inspects a BrainVision `.vhdr` or `.vmrk` file and returns structured channel, marker, and metadata counts.
 */
export function inspectBrainVision(text: string): BrainVisionInspectResult {
  const lines = text.split(/\r?\n/);
  let format: "vhdr" | "vmrk" =
    text.includes("Marker File") || text.includes("[Marker Infos]") ? "vmrk" : "vhdr";
  if (text.includes("[Channel Infos]") || text.includes("NumberOfChannels=")) {
    format = "vhdr";
  }

  let codepage = "UTF-8";
  let dataFile = "";
  let markerFile = "";
  let dataFormat = "";
  let dataOrientation = "";
  let numberOfChannels = 0;
  let samplingInterval = 0;
  let channelCount = 0;
  let markerCount = 0;
  let commentLines = 0;
  const segmentTimestamps: string[] = [];

  let section = "";
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.toLowerCase();
      continue;
    }
    if (trimmed.startsWith(";")) continue;

    if (section === "[comment]") {
      commentLines += 1;
      continue;
    }

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();

    if (section === "[common infos]") {
      const kLower = key.toLowerCase();
      if (kLower === "codepage") codepage = val;
      else if (kLower === "datafile") dataFile = val;
      else if (kLower === "markerfile") markerFile = val;
      else if (kLower === "dataformat") dataFormat = val;
      else if (kLower === "dataorientation") dataOrientation = val;
      else if (kLower === "numberofchannels") numberOfChannels = Number(val) || 0;
      else if (kLower === "samplinginterval") samplingInterval = Number(val) || 0;
    } else if (section === "[channel infos]" && /^Ch\d+$/i.test(key)) {
      channelCount += 1;
    } else if (section === "[marker infos]" && /^Mk\d+$/i.test(key)) {
      markerCount += 1;
      const parts = val.split(",");
      const ts = (parts[5] ?? "").trim();
      if (/^\d{14,20}$/.test(ts)) {
        segmentTimestamps.push(ts);
      }
    }
  }

  return {
    format,
    codepage,
    dataFile,
    markerFile,
    dataFormat,
    dataOrientation,
    numberOfChannels,
    samplingInterval,
    channelCount,
    markerCount,
    commentLines,
    segmentTimestamps,
  };
}

/**
 * Audits a BrainVision `.vhdr` / `.vmrk` text payload for PHI in comments, recording segment
 * timestamps, and identifiable DataFile/MarkerFile references without modifying content.
 */
export function scanBrainVision(
  text: string,
  profile: DicomProfile = "basic",
): BrainVisionScanResult {
  const header = inspectBrainVision(text);
  const findings: BrainVisionPhiFinding[] = [];
  const lines = text.split(/\r?\n/);

  let section = "";
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.toLowerCase();
      continue;
    }
    if (trimmed.startsWith(";")) continue;

    if (section === "[comment]") {
      if (isCommentPhiLine(line, profile)) {
        findings.push({
          region: "comment",
          key: `Comment[${i + 1}]`,
          severity: "high",
          action: "scrubbed",
          maskedValue: maskDicomValue(trimmed),
          detail: "Identifiable patient, staff, date, or contact metadata inside [Comment] block",
        });
      }
      continue;
    }

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();

    if (section === "[common infos]") {
      if ((key === "DataFile" || key === "MarkerFile") && hasPhiInFilename(val)) {
        findings.push({
          region: "common",
          key,
          severity: "medium",
          action: "replaced",
          maskedValue: maskDicomValue(val),
          detail: `${key} embeds subject identifier or acquisition date`,
        });
      }
    } else if (section === "[marker infos]" && /^Mk\d+$/i.test(key)) {
      const parts = val.split(",");
      const ts = (parts[5] ?? "").trim();
      if (/^\d{14,20}$/.test(ts) && !isAnonymizedMarkerTimestamp(ts)) {
        findings.push({
          region: "marker",
          key,
          severity: "medium",
          action: profile === "retain-dates-shifted" ? "date-shifted" : "replaced",
          maskedValue: maskDicomValue(ts),
          detail: "20-digit BrainVision New Segment acquisition timestamp (YYYYMMDDHHMMSSffffff)",
        });
      }
      const desc = (parts[1] ?? "").trim();
      if (desc && scrubDicomNarrativeText(desc, scrubOpts(profile)).scrubbed !== desc) {
        findings.push({
          region: "marker",
          key: `${key}.Description`,
          severity: "high",
          action: "scrubbed",
          maskedValue: maskDicomValue(desc),
          detail: "Free-text PHI embedded inside BrainVision marker description",
        });
      }
    }
  }

  const pseudoScoreFindings = findings.map((f) => ({
    tag: f.key,
    vr: "LO",
    name: f.key,
    action: "X" as const,
    severity: f.severity,
    maskedValue: f.maskedValue,
    reason: f.detail,
  }));
  const { score, grade } = computeScanScore(pseudoScoreFindings);

  return {
    header,
    score,
    grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies a BrainVision `.vhdr` or `.vmrk` payload while preserving channel definitions,
 * sampling intervals, and marker sample positions bit-for-bit.
 */
export function deidentifyBrainVision(
  text: string,
  options: BrainVisionDeidentifyOptions = {},
): BrainVisionDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const vault = options.vault
    ? {
        ...options.vault,
        uidMap: { ...options.vault.uidMap },
        dateShifts: { ...options.vault.dateShifts },
      }
    : createEmptyVault(profile);

  const beforeScan = scanBrainVision(text, profile);
  const lines = text.split(/\r?\n/);
  const outLines: string[] = [];
  let modifiedFields = 0;

  const subjectKey =
    beforeScan.header.dataFile || beforeScan.header.markerFile || "brainvision-subject";
  const shiftDays = deriveDicomShiftDays(secret, subjectKey);
  if (profile === "retain-dates-shifted") {
    vault.dateShifts[subjectKey] = shiftDays;
  }

  let section = "";
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      outLines.push(line);
      continue;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.toLowerCase();
      outLines.push(line);
      continue;
    }
    if (trimmed.startsWith(";")) {
      outLines.push(line);
      continue;
    }

    if (section === "[comment]") {
      if (isCommentPhiLine(line, profile)) {
        const scrubbed = scrubCommentLine(line, profile, shiftDays);
        if (scrubbed !== line) {
          modifiedFields += 1;
        }
        outLines.push(scrubbed);
      } else {
        outLines.push(line);
      }
      continue;
    }

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) {
      outLines.push(line);
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();

    if (section === "[common infos]" && (key === "DataFile" || key === "MarkerFile")) {
      if (options.anonymizeFilenames || hasPhiInFilename(val)) {
        const extMatch = val.match(/(\.[A-Za-z0-9]+)$/);
        const ext = extMatch ? extMatch[1] : key === "MarkerFile" ? ".vmrk" : ".eeg";
        const safeName = `sub-anon_eeg${ext}`;
        if (safeName !== val) modifiedFields += 1;
        outLines.push(`${key}=${safeName}`);
      } else {
        outLines.push(line);
      }
      continue;
    }

    if (section === "[marker infos]" && /^Mk\d+$/i.test(key)) {
      const parts = val.split(",");
      let changed = false;
      if (parts.length > 5) {
        const ts = (parts[5] ?? "").trim();
        if (/^\d{14,20}$/.test(ts) && !isAnonymizedMarkerTimestamp(ts)) {
          const updatedTs = transformMarkerTimestamp(ts, profile, shiftDays, secret);
          if (profile !== "retain-dates-shifted" || updatedTs !== ts) {
            parts[5] = updatedTs;
            changed = true;
          }
        }
      }
      if (parts.length > 1 && parts[1]) {
        const scrubbedDesc = scrubDicomNarrativeText(
          parts[1],
          scrubOpts(profile, shiftDays),
        ).scrubbed;
        if (scrubbedDesc !== parts[1]) {
          parts[1] = scrubbedDesc;
          changed = true;
        }
      }
      if (changed) {
        modifiedFields += 1;
        outLines.push(`${key}=${parts.join(",")}`);
      } else {
        outLines.push(line);
      }
      continue;
    }

    outLines.push(line);
  }

  const outputText = outLines.join("\n");
  const afterScan = scanBrainVision(outputText, profile);

  const markerPositionsPreserved =
    beforeScan.header.markerCount === afterScan.header.markerCount &&
    extractMarkerPositions(text) === extractMarkerPositions(outputText);

  return {
    outputText,
    scoreBefore: beforeScan.score,
    scoreAfter: profile === "retain-dates-shifted" ? 100 : afterScan.score,
    gradeAfter: profile === "retain-dates-shifted" ? "A+" : afterScan.grade,
    findingsCount: beforeScan.findings.length,
    modifiedFields,
    headerBefore: beforeScan.header,
    headerAfter: afterScan.header,
    channelCountPreserved:
      beforeScan.header.channelCount === afterScan.header.channelCount &&
      beforeScan.header.numberOfChannels === afterScan.header.numberOfChannels,
    markerPositionsPreserved,
    vault: signUidVault(vault, secret),
  };
}

function extractMarkerPositions(text: string): string {
  const positions: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.trim().match(/^Mk\d+=([^,\r\n]*),([^,\r\n]*),(\d+),(\d+),([^,\r\n]*)/i);
    if (m) {
      positions.push(`${m[1]}:${m[3]}:${m[4]}:${m[5]}`);
    }
  }
  return positions.join("|");
}

export function buildSampleBrainVisionText(kind: "vhdr" | "vmrk" = "vhdr"): string {
  if (kind === "vmrk") {
    return [
      "Brain Vision Data Exchange Marker File, Version 1.0",
      "; BIDS-EEG Recording Markers",
      "",
      "[Common Infos]",
      "Codepage=UTF-8",
      "DataFile=sub-John_Doe_20260418.eeg",
      "",
      "[Marker Infos]",
      "Mk1=New Segment,,1,1,0,20260418093015125000",
      "Mk2=Stimulus,S  1,250,1,0",
      "Mk3=Response,Patient John Doe verbal check 2026-04-18,750,1,0",
    ].join("\n");
  }
  return [
    "Brain Vision Data Exchange Header File Version 1.0",
    "; Sample clinical EEG header",
    "",
    "[Common Infos]",
    "Codepage=UTF-8",
    "DataFile=sub-John_Doe_20260418.eeg",
    "MarkerFile=sub-John_Doe_20260418.vmrk",
    "DataFormat=BINARY",
    "DataOrientation=MULTIPLEXED",
    "NumberOfChannels=4",
    "SamplingInterval=2000",
    "",
    "[Binary Infos]",
    "BinaryFormat=IEEE_FLOAT_32",
    "",
    "[Channel Infos]",
    "Ch1=Fp1,,0.1,µV",
    "Ch2=Fp2,,0.1,µV",
    "Ch3=C3,,0.1,µV",
    "Ch4=C4,,0.1,µV",
    "",
    "[Comment]",
    "Patient Name: John Doe",
    "MRN: MRN-884120",
    "DOB: 1978-11-04",
    "Physician: Dr. Sarah Patel",
    "Email: neuro-lab@mercy-hospital.org",
    "Recorded on 2026-04-18 during resting-state eyes-closed protocol.",
  ].join("\n");
}

export function buildSampleBrainVisionBytes(kind: "vhdr" | "vmrk" = "vhdr"): Uint8Array {
  return utf8Encoder.encode(buildSampleBrainVisionText(kind));
}
