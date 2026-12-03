import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface BrukerInspectResult {
  format: "bruker";
  title: string;
  jcampdx: string;
  echoTime: number;
  repetitionTime: number;
  matrix: number[];
  fov: number[];
  sliceThickness: number;
  subjectName: string;
  subjectId: string;
  studyDate: string;
  studyUid: string;
  keyValues: Record<string, string>;
}

export interface BrukerPhiFinding {
  key: string;
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface BrukerScanResult {
  header: BrukerInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: BrukerPhiFinding[];
}

export interface BrukerDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface BrukerDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  redactedKeys: number;
  physicsPreserved: boolean;
  findings: BrukerPhiFinding[];
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const SAFE_PLACEHOLDERS = [
  /^\[redacted\]$/i,
  /^subj-redacted$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^unknown$/i,
  /^19000101$/,
  /^1900-01-01$/,
];

const SAFE_PHYSICS_KEYS = new Set([
  "title",
  "jcampdx",
  "data type",
  "origin",
  "pvm_echotime",
  "pvm_repetitiontime",
  "pvm_matrix",
  "pvm_fov",
  "pvm_slicethick",
  "pvm_spatresol",
  "pvm_nrepetitions",
  "pvm_nave",
  "acq_dim",
  "acq_size",
  "acq_fov",
  "acq_slice_thick",
  "visucoresize",
  "visucoreextent",
  "visucorewordtype",
  "subject_type",
  "subject_sex",
  "end",
]);

function unwrapJcampString(val: string): string {
  const trimmed = val.trim();
  const angle = trimmed.match(/^<([\s\S]*)>$/);
  if (angle) return (angle[1] ?? "").trim();
  return trimmed;
}

function isAngleWrapped(val: string): boolean {
  const trimmed = val.trim();
  return trimmed.startsWith("<") && trimmed.endsWith(">");
}

function formatReplacement(originalVal: string, replacement: string): string {
  if (isAngleWrapped(originalVal)) {
    return `<${replacement}>`;
  }
  return replacement;
}

function isPlaceholderValue(val: string): boolean {
  const unwrapped = unwrapJcampString(val);
  if (!unwrapped) return true;
  if (/^\[(?:REDACTED(?:_[A-Z0-9_]+)?|UID_[^\]]+)\]$/.test(unwrapped)) return true;
  if (/^2\.25\.\d+$/.test(unwrapped)) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(unwrapped));
}

function maskPreview(val: string): string {
  const clean = unwrapJcampString(val);
  if (clean.length <= 4) return "*".repeat(clean.length);
  return `${clean.slice(0, 2)}${"*".repeat(Math.min(10, clean.length - 4))}${clean.slice(-2)}`;
}

interface ParsedEntry {
  rawKey: string;
  normKey: string;
  lineStart: number;
  lineEnd: number;
  headerPrefix: string;
  dimPrefix: string;
  rawValue: string;
}

function parseBrukerEntries(text: string): ParsedEntry[] {
  const lines = text.split(/\r?\n/);
  const entries: ParsedEntry[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    const match = line.match(/^(##\$?([A-Za-z0-9_ .-]+)=)([\s\S]*)$/);
    if (match) {
      const headerPrefix = match[1] ?? "";
      const rawKey = (match[2] ?? "").trim();
      const normKey = rawKey.toLowerCase();
      let rest = (match[3] ?? "").trim();
      let lineEnd = i;
      let dimPrefix = "";

      if (/^\(\s*\d+(?:\s*,\s*\d+)*\s*\)$/.test(rest) && i + 1 < lines.length) {
        const nextLine = (lines[i + 1] ?? "").trim();
        if (!nextLine.startsWith("##")) {
          dimPrefix = `${rest}\n`;
          rest = nextLine;
          lineEnd = i + 1;
        }
      }
      entries.push({
        rawKey,
        normKey,
        lineStart: i,
        lineEnd,
        headerPrefix,
        dimPrefix,
        rawValue: rest,
      });
      i = lineEnd + 1;
      continue;
    }
    i += 1;
  }
  return entries;
}

function parseNumberList(raw: string): number[] {
  return raw
    .trim()
    .split(/[\s,]+/)
    .map((tok) => Number(tok))
    .filter((n) => Number.isFinite(n));
}

function classifyBrukerKey(
  normKey: string,
  profile: DicomProfile,
): {
  action: "keep" | "redact" | "anon" | "uid" | "date" | "zero-date" | "zero-dob";
  severity: Severity;
} {
  if (SAFE_PHYSICS_KEYS.has(normKey)) {
    return { action: "keep", severity: "low" };
  }
  if (
    normKey.includes("uid") ||
    normKey === "pvm_studyuid" ||
    normKey === "visu_uid" ||
    normKey === "visuuid" ||
    normKey === "visustudyuid"
  ) {
    return { action: "uid", severity: "high" };
  }
  if (normKey.includes("birth") || normKey.includes("dob") || normKey === "subject_dbirth") {
    return { action: "zero-dob", severity: "critical" };
  }
  if (normKey.includes("date") || normKey === "subject_date" || normKey === "visustudydate") {
    return {
      action: profile === "retain-dates-shifted" ? "date" : "zero-date",
      severity: "high",
    };
  }
  if (
    normKey === "subject_name_string" ||
    normKey === "subject_name" ||
    normKey === "visusubjectname" ||
    normKey.includes("patient_name")
  ) {
    return { action: "anon", severity: "critical" };
  }
  if (
    normKey === "owner" ||
    normKey === "subject_id" ||
    normKey === "subject_study_name" ||
    normKey === "subject_entry" ||
    normKey === "subject_comment" ||
    normKey === "acq_operator" ||
    normKey === "acq_institution" ||
    normKey === "visusubjectid" ||
    normKey === "visuinstitution" ||
    normKey === "visustationname" ||
    normKey === "visuoperator" ||
    normKey.includes("physician") ||
    normKey.includes("operator") ||
    normKey.includes("institution") ||
    normKey.includes("hospital") ||
    normKey.includes("station") ||
    normKey.includes("comment") ||
    normKey.includes("owner")
  ) {
    if (
      profile === "retain-device" &&
      (normKey.includes("institution") || normKey.includes("station"))
    ) {
      return { action: "keep", severity: "low" };
    }
    return { action: "redact", severity: "high" };
  }
  return { action: "keep", severity: "low" };
}

function toText(input: Uint8Array | string): string {
  return typeof input === "string" ? input : utf8Decoder.decode(input);
}

/**
 * Checks whether an ASCII string is a Bruker ParaVision JCAMP-DX parameter file.
 */
export function isBrukerText(text: string): boolean {
  const hasJcampHeader = /^##(?:TITLE|JCAMPDX)=/m.test(text);
  const hasBrukerNamespace = /^##\$(?:SUBJECT_|ACQ_|PVM_|Visu)/m.test(text);
  return hasJcampHeader && hasBrukerNamespace;
}

/**
 * Checks whether raw bytes represent a Bruker ParaVision JCAMP-DX parameter file.
 */
export function isBrukerBytes(bytes: Uint8Array): boolean {
  return isBrukerText(utf8Decoder.decode(bytes.subarray(0, Math.min(4096, bytes.byteLength))));
}

/**
 * Parses Bruker ParaVision JCAMP-DX MRI metadata and acquisition geometry.
 */
export function inspectBruker(input: Uint8Array | string): BrukerInspectResult {
  const text = toText(input);
  const entries = parseBrukerEntries(text);
  const kv: Record<string, string> = {};
  for (const e of entries) {
    kv[e.normKey] = unwrapJcampString(e.rawValue);
  }
  const echoTime = Number(kv.pvm_echotime ?? "0") || 0;
  const repetitionTime = Number(kv.pvm_repetitiontime ?? "0") || 0;
  const matrix = parseNumberList(kv.pvm_matrix ?? kv.visucoresize ?? "");
  const fov = parseNumberList(kv.pvm_fov ?? kv.visucoreextent ?? "");
  const sliceThickness = Number(kv.pvm_slicethick ?? kv.acq_slice_thick ?? "0") || 0;

  return {
    format: "bruker",
    title: kv.title ?? "",
    jcampdx: kv.jcampdx ?? "",
    echoTime,
    repetitionTime,
    matrix,
    fov,
    sliceThickness,
    subjectName: kv.subject_name_string ?? kv.visusubjectname ?? kv.subject_name ?? "",
    subjectId: kv.subject_id ?? kv.visusubjectid ?? "",
    studyDate: kv.subject_date ?? kv.visustudydate ?? "",
    studyUid: kv.pvm_studyuid ?? kv.visustudyuid ?? kv.visuuid ?? "",
    keyValues: kv,
  };
}

/**
 * Audits a Bruker ParaVision JCAMP-DX file for unredacted subject/operator PHI & traceable study UIDs.
 */
export function scanBruker(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): BrukerScanResult {
  const text = toText(input);
  const header = inspectBruker(text);
  const entries = parseBrukerEntries(text);
  const findings: BrukerPhiFinding[] = [];

  for (const e of entries) {
    const cls = classifyBrukerKey(e.normKey, profile);
    if (cls.action === "keep" || isPlaceholderValue(e.rawValue)) continue;
    const action: BrukerPhiFinding["action"] =
      cls.action === "uid" ? "uid-remapped" : cls.action === "date" ? "date-shifted" : "redacted";
    findings.push({
      key: e.rawKey,
      severity: cls.severity,
      action,
      maskedValue: maskPreview(e.rawValue),
      detail: `Bruker JCAMP-DX ##${e.rawKey} contains ${cls.action} PHI metadata`,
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
 * De-identifies a Bruker ParaVision JCAMP-DX MRI parameter file while preserving pulse-sequence & FOV physics.
 */
export function deidentifyBruker(
  input: Uint8Array | string,
  options: BrukerDeidentifyOptions = {},
): BrukerDeidentifyResult {
  const text = toText(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-default-secret";
  const before = scanBruker(text, profile);
  const entries = parseBrukerEntries(text);
  const lines = text.split(/\r?\n/);

  const vault: UidVaultData = options.vault
    ? { ...options.vault, uidMap: { ...options.vault.uidMap } }
    : createEmptyVault(profile);
  const subjectKey = before.header.subjectId || before.header.studyUid || "bruker-subject";
  const shiftDays = deriveDicomShiftDays(subjectKey, secret);

  let remappedUids = 0;
  let redactedKeys = 0;

  for (const e of entries) {
    const cls = classifyBrukerKey(e.normKey, profile);
    if (cls.action === "keep" || isPlaceholderValue(e.rawValue)) continue;

    const unwrapped = unwrapJcampString(e.rawValue);
    let rep = "[REDACTED]";
    if (cls.action === "anon") {
      rep = "ANONYMOUS";
      redactedKeys += 1;
    } else if (cls.action === "zero-dob" || cls.action === "zero-date") {
      rep = "19000101";
      redactedKeys += 1;
    } else if (cls.action === "date") {
      const compactMatch = unwrapped.match(/(\d{4})[-/]?(\d{2})[-/]?(\d{2})/);
      if (compactMatch) {
        const yyyymmdd = `${compactMatch[1]}${compactMatch[2]}${compactMatch[3]}`;
        rep = shiftDicomDate(yyyymmdd, shiftDays);
      } else {
        rep = "19000101";
      }
      redactedKeys += 1;
    } else if (cls.action === "uid") {
      const mapped = vault.uidMap[unwrapped] ?? deriveDicomUid(unwrapped, secret);
      vault.uidMap[unwrapped] = mapped;
      rep = mapped;
      remappedUids += 1;
    } else if (e.normKey === "subject_id" || e.normKey === "visusubjectid") {
      rep = "SUBJ-REDACTED";
      redactedKeys += 1;
    } else {
      rep = "[REDACTED]";
      redactedKeys += 1;
    }

    const formatted = formatReplacement(e.rawValue, rep);
    if (e.dimPrefix && e.lineEnd > e.lineStart) {
      lines[e.lineStart] = `${e.headerPrefix}${e.dimPrefix.trimEnd()}`;
      lines[e.lineEnd] = formatted;
    } else {
      lines[e.lineStart] = `${e.headerPrefix}${formatted}`;
    }
  }

  const outputText = `${lines.join("\n").replace(/\n+$/, "")}\n`;
  const outputBytes = utf8Encoder.encode(outputText);
  const after = scanBruker(outputText, profile);
  const signedVault = signUidVault(vault, secret);

  const physicsPreserved =
    before.header.echoTime === after.header.echoTime &&
    before.header.repetitionTime === after.header.repetitionTime &&
    before.header.sliceThickness === after.header.sliceThickness &&
    JSON.stringify(before.header.matrix) === JSON.stringify(after.header.matrix) &&
    JSON.stringify(before.header.fov) === JSON.stringify(after.header.fov);

  return {
    outputText,
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    redactedKeys,
    physicsPreserved,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleBrukerText(): string {
  const lines = [
    "##TITLE=Parameter List, ParaVision 6.0.1",
    "##JCAMPDX=4.24",
    "##DATATYPE=Parameter Values",
    "##ORIGIN=Bruker BioSpin MRI GmbH",
    "##OWNER=dr.marcus.bell",
    "##$SUBJECT_id=( 60 )",
    "<BRUKER-MRN-193402>",
    "##$SUBJECT_name_string=( 64 )",
    "<Vance^Elena>",
    "##$SUBJECT_study_name=( 64 )",
    "<Hippocampus_7T_Vance>",
    "##$SUBJECT_dbirth=( 16 )",
    "<19340512>",
    "##$SUBJECT_date=( 24 )",
    "<20250314>",
    "##$SUBJECT_sex=FEMALE",
    "##$ACQ_operator=( 64 )",
    "<Tech_Hannah_Park>",
    "##$ACQ_institution=( 64 )",
    "<Nordic Preclinical 7T Center>",
    "##$PVM_StudyUid=( 64 )",
    "<2.16.756.5.5.100.3611280983.20250314>",
    "##$PVM_EchoTime=35",
    "##$PVM_RepetitionTime=2500",
    "##$PVM_Matrix=( 2 )",
    "128 128",
    "##$PVM_Fov=( 2 )",
    "25.6 25.6",
    "##$PVM_SliceThick=1.2",
    "##$ACQ_dim=2",
    "##END=",
  ];
  return `${lines.join("\n")}\n`;
}

export function buildSampleBrukerBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleBrukerText());
}
