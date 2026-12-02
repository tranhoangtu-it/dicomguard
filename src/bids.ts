import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface BidsInspectResult {
  modality: string;
  manufacturer: string;
  fieldStrength?: number;
  repetitionTime?: number;
  echoTime?: number;
  conversionSoftware?: string;
  patientIdentityRemoved: boolean;
  deidentificationMethod?: string;
  keyCount: number;
  data: Record<string, unknown>;
}

export interface BidsPhiFinding {
  key: string;
  severity: Severity;
  action: "removed" | "replaced" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface BidsScanResult {
  header: BidsInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: BidsPhiFinding[];
}

export interface BidsDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface BidsDeidentifyResult {
  output: string;
  data: Record<string, unknown>;
  modality: string;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  removedKeys: number;
  replacedKeys: number;
  remappedUids: number;
  findings: BidsPhiFinding[];
  vault: UidVaultData;
}

const BIDS_PHYSICS_MARKERS = new Set([
  "RepetitionTime",
  "EchoTime",
  "MagneticFieldStrength",
  "FlipAngle",
  "ConversionSoftware",
  "ImageType",
  "Manufacturer",
  "SliceTiming",
  "PhaseEncodingDirection",
  "EffectiveEchoSpacing",
  "VoxelSize",
]);

const BIDS_UID_KEYS = new Set(["StudyInstanceUID", "SeriesInstanceUID", "FrameOfReferenceUID"]);

const BIDS_REMOVE_KEYS = new Set([
  "InstitutionName",
  "InstitutionAddress",
  "InstitutionalDepartmentName",
  "ReferringPhysicianName",
  "PerformingPhysicianName",
  "OperatorsName",
  "AccessionNumber",
  "StudyID",
  "ProcedureStepDescription",
]);

const BIDS_DEVICE_KEYS = new Set(["DeviceSerialNumber", "StationName"]);

const BIDS_DATE_KEYS = new Set(["AcquisitionDateTime", "StudyDate", "SeriesDate"]);

const BIDS_NARRATIVE_KEYS = new Set(["SeriesDescription", "ProtocolName", "ImageComments"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCleanMarker(value: string): boolean {
  const upper = value.trim().toUpperCase();
  return (
    upper === "" ||
    upper === "ANONYMOUS" ||
    upper === "ANON" ||
    upper === "REDACTED" ||
    upper === "[REDACTED]" ||
    /^2\.25\.\d+$/.test(upper)
  );
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractBidsKnownTokens(data: Record<string, unknown>): string[] {
  const tokens = new Set<string>();
  for (const field of ["PatientName", "PatientID", "ReferringPhysicianName"]) {
    const raw = data[field];
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed || isCleanMarker(trimmed)) continue;
    for (const part of trimmed.split(/[\s^,;=]+/)) {
      const cleanPart = part.trim();
      if (
        cleanPart.length >= 3 &&
        !isCleanMarker(cleanPart) &&
        !/^(MD|DO|PHD|RN)$/i.test(cleanPart)
      ) {
        tokens.add(cleanPart);
      }
    }
  }
  return [...tokens];
}

function scrubBidsNarrative(
  text: string,
  knownTokens: string[],
  profile: DicomProfile,
  shiftDays: number,
): string {
  let { scrubbed } = scrubDicomNarrativeText(text, {
    profile,
    shiftDays,
    capAgeOver89: true,
    referenceYear: 2026,
  });
  for (const token of knownTokens) {
    const re = new RegExp(`(?<![A-Za-z0-9])${escapeRegExp(token)}(?![A-Za-z0-9])`, "gi");
    scrubbed = scrubbed.replace(re, "[REDACTED]");
  }
  return scrubbed;
}

function shiftIsoOrBidsDate(raw: string, shiftDays: number, referenceYear = 2026): string {
  const trimmed = raw.trim();
  // Matches ISO 8601 datetime e.g. 2026-05-14T09:30:12.000000 or date 2026-05-14
  const isoMatch = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})(.*)$/);
  if (isoMatch) {
    const compact = `${isoMatch[1]}${isoMatch[2]}${isoMatch[3]}`;
    const shifted = shiftDicomDate(compact, shiftDays);
    if (!shifted) return trimmed;
    const yyyy = shifted.slice(0, 4);
    const mm = shifted.slice(4, 6);
    const dd = shifted.slice(6, 8);
    return `${yyyy}-${mm}-${dd}${isoMatch[4] ?? ""}`;
  }
  if (/^\d{8}$/.test(trimmed)) {
    return shiftDicomDate(trimmed, shiftDays) || trimmed;
  }
  const year = Number(trimmed.slice(0, 4));
  if (Number.isFinite(year) && referenceYear - year > 89) {
    return "1900-01-01";
  }
  return trimmed;
}

function shiftBidsBirthDate(raw: string, shiftDays: number, referenceYear = 2026): string {
  const compact = raw.replace(/-/g, "").trim();
  const year = /^\d{8}$/.test(compact) ? Number(compact.slice(0, 4)) : undefined;
  if (year !== undefined && referenceYear - year > 89) {
    return "1900-01-01";
  }
  return shiftIsoOrBidsDate(raw, shiftDays, referenceYear);
}

/**
 * Returns true if the input string parses as a neuroimaging BIDS Sidecar JSON object
 * (distinguished from DICOMweb 8-hex-tag JSON objects).
 */
export function isBidsSidecarJson(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed.startsWith("{")) return false;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!isPlainObject(parsed)) return false;
    const keys = Object.keys(parsed);
    if (keys.some((k) => /^[0-9A-Fa-f]{8}$/.test(k))) {
      return false;
    }
    if ("Modality" in parsed && keys.some((k) => BIDS_PHYSICS_MARKERS.has(k))) {
      return true;
    }
    let markerHits = 0;
    for (const k of keys) {
      if (BIDS_PHYSICS_MARKERS.has(k)) markerHits += 1;
    }
    return markerHits >= 2;
  } catch {
    return false;
  }
}

/**
 * Inspects a BIDS sidecar JSON metadata document without mutating it.
 */
export function inspectBidsSidecar(input: string): BidsInspectResult {
  const parsed = JSON.parse(input) as unknown;
  if (!isPlainObject(parsed)) {
    throw new Error("Input JSON is not a valid BIDS sidecar object.");
  }
  return {
    modality: typeof parsed.Modality === "string" ? parsed.Modality : "UNKNOWN",
    manufacturer: typeof parsed.Manufacturer === "string" ? parsed.Manufacturer : "UNKNOWN",
    fieldStrength:
      typeof parsed.MagneticFieldStrength === "number" ? parsed.MagneticFieldStrength : undefined,
    repetitionTime: typeof parsed.RepetitionTime === "number" ? parsed.RepetitionTime : undefined,
    echoTime: typeof parsed.EchoTime === "number" ? parsed.EchoTime : undefined,
    conversionSoftware:
      typeof parsed.ConversionSoftware === "string" ? parsed.ConversionSoftware : undefined,
    patientIdentityRemoved: parsed.PatientIdentityRemoved === "YES",
    deidentificationMethod:
      typeof parsed.DeidentificationMethod === "string" ? parsed.DeidentificationMethod : undefined,
    keyCount: Object.keys(parsed).length,
    data: parsed,
  };
}

/**
 * Audits a BIDS neuroimaging JSON sidecar for leaked dcm2niix PHI fields per NEMA PS3.15.
 */
export function scanBidsSidecar(input: string, profile: DicomProfile = "basic"): BidsScanResult {
  const header = inspectBidsSidecar(input);
  const data = header.data;
  const alreadyClean =
    header.patientIdentityRemoved ||
    Boolean(header.deidentificationMethod?.startsWith("dicomguard"));
  const knownTokens = extractBidsKnownTokens(data);
  const findings: BidsPhiFinding[] = [];

  for (const [key, rawVal] of Object.entries(data)) {
    if (typeof rawVal !== "string") continue;
    const val = rawVal.trim();
    if (!val) continue;

    if (BIDS_UID_KEYS.has(key)) {
      if (/^2\.25\.\d+$/.test(val)) continue;
      findings.push({
        key,
        severity: "high",
        action: "uid-remapped",
        maskedValue: maskDicomValue(val),
        detail: `BIDS UID '${key}' remapped deterministically to 2.25.*`,
      });
      continue;
    }

    if (key === "PatientName") {
      if (isCleanMarker(val)) continue;
      findings.push({
        key,
        severity: "critical",
        action: "replaced",
        maskedValue: maskDicomValue(val),
        detail: "Leaked PatientName replaced with ANONYMOUS",
      });
      continue;
    }

    if (key === "PatientID") {
      if (isCleanMarker(val)) continue;
      findings.push({
        key,
        severity: "critical",
        action: "replaced",
        maskedValue: maskDicomValue(val),
        detail: "Leaked PatientID replaced with ANON",
      });
      continue;
    }

    if (key === "PatientBirthDate") {
      const compactDob = val.replace(/-/g, "").trim();
      if (compactDob === "19000101") continue;
      const year = /^\d{8}$/.test(compactDob) ? Number(compactDob.slice(0, 4)) : undefined;
      if (
        profile === "retain-dates-shifted" &&
        alreadyClean &&
        year !== undefined &&
        2026 - year <= 89
      ) {
        continue;
      }
      findings.push({
        key,
        severity: "critical",
        action: profile === "retain-dates-shifted" ? "date-shifted" : "replaced",
        maskedValue: maskDicomValue(val),
        detail: "BIDS PatientBirthDate capped/redacted per HIPAA & NEMA PS3.15",
      });
      continue;
    }

    if (BIDS_REMOVE_KEYS.has(key)) {
      if (isCleanMarker(val)) continue;
      findings.push({
        key,
        severity: "high",
        action: "removed",
        maskedValue: maskDicomValue(val),
        detail: `Institution/physician/accession metadata key '${key}' removed`,
      });
      continue;
    }

    if (BIDS_DEVICE_KEYS.has(key)) {
      if (profile === "retain-device" || isCleanMarker(val)) continue;
      findings.push({
        key,
        severity: "medium",
        action: "removed",
        maskedValue: maskDicomValue(val),
        detail: `Scanner identifier key '${key}' removed`,
      });
      continue;
    }

    if (BIDS_DATE_KEYS.has(key)) {
      if (profile === "retain-dates-shifted" && alreadyClean) continue;
      findings.push({
        key,
        severity: "medium",
        action: profile === "retain-dates-shifted" ? "date-shifted" : "removed",
        maskedValue: maskDicomValue(val),
        detail:
          profile === "retain-dates-shifted"
            ? `Acquisition timestamp key '${key}' shifted deterministically`
            : `Acquisition timestamp key '${key}' removed`,
      });
      continue;
    }

    if (BIDS_NARRATIVE_KEYS.has(key)) {
      const scrubbed = scrubBidsNarrative(val, knownTokens, profile, 0);
      if (scrubbed !== val) {
        findings.push({
          key,
          severity: "high",
          action: "replaced",
          maskedValue: maskDicomValue(val),
          detail: `Embedded narrative PHI detected inside '${key}'`,
        });
      }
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
 * De-identifies a BIDS neuroimaging JSON sidecar per NEMA PS3.15 while preserving
 * MRI/CT acquisition physics parameters (TR, TE, FlipAngle, MagneticFieldStrength, SliceTiming).
 */
export function deidentifyBidsSidecar(
  input: string,
  options: BidsDeidentifyOptions = {},
): BidsDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const vault: UidVaultData = options.vault
    ? {
        ...options.vault,
        uidMap: { ...options.vault.uidMap },
        dateShifts: { ...options.vault.dateShifts },
      }
    : createEmptyVault(profile);

  const before = scanBidsSidecar(input, profile);
  const knownTokens = extractBidsKnownTokens(before.header.data);
  const subjectKey =
    (typeof before.header.data.PatientID === "string" && before.header.data.PatientID.trim()) ||
    (typeof before.header.data.StudyInstanceUID === "string" &&
      before.header.data.StudyInstanceUID.trim()) ||
    "bids-default";
  const shiftDays = vault.dateShifts[subjectKey] ?? deriveDicomShiftDays(secret, subjectKey);
  vault.dateShifts[subjectKey] = shiftDays;

  const out: Record<string, unknown> = {};
  let removedKeys = 0;
  let replacedKeys = 0;
  let remappedUids = 0;

  for (const [key, rawVal] of Object.entries(before.header.data)) {
    if (typeof rawVal !== "string") {
      out[key] = rawVal;
      continue;
    }
    const val = rawVal.trim();

    if (BIDS_UID_KEYS.has(key)) {
      if (val && !/^2\.25\.\d+$/.test(val)) {
        const mapped = vault.uidMap[val] ?? deriveDicomUid(secret, val);
        vault.uidMap[val] = mapped;
        out[key] = mapped;
        remappedUids += 1;
      } else {
        out[key] = rawVal;
      }
      continue;
    }

    if (key === "PatientName") {
      if (!isCleanMarker(val)) replacedKeys += 1;
      out[key] = "ANONYMOUS";
      continue;
    }

    if (key === "PatientID") {
      if (!isCleanMarker(val)) replacedKeys += 1;
      out[key] = "ANON";
      continue;
    }

    if (key === "PatientBirthDate") {
      const compactDob = val.replace(/-/g, "").trim();
      if (profile === "retain-dates-shifted" && compactDob !== "19000101") {
        out[key] = shiftBidsBirthDate(val, shiftDays);
        replacedKeys += 1;
      } else {
        if (compactDob !== "19000101") replacedKeys += 1;
        out[key] = "1900-01-01";
      }
      continue;
    }

    if (BIDS_REMOVE_KEYS.has(key)) {
      removedKeys += 1;
      continue;
    }

    if (BIDS_DEVICE_KEYS.has(key)) {
      if (profile === "retain-device") {
        out[key] = rawVal;
      } else {
        removedKeys += 1;
      }
      continue;
    }

    if (BIDS_DATE_KEYS.has(key)) {
      if (profile === "retain-dates-shifted") {
        out[key] = shiftIsoOrBidsDate(val, shiftDays);
        replacedKeys += 1;
      } else {
        removedKeys += 1;
      }
      continue;
    }

    if (BIDS_NARRATIVE_KEYS.has(key)) {
      const scrubbed = scrubBidsNarrative(rawVal, knownTokens, profile, shiftDays);
      if (scrubbed !== rawVal) replacedKeys += 1;
      out[key] = scrubbed;
      continue;
    }

    out[key] = rawVal;
  }

  out.PatientIdentityRemoved = "YES";
  out.DeidentificationMethod = "dicomguard NEMA PS3.15 BIDS";

  const output = JSON.stringify(out, null, 2);
  const after = scanBidsSidecar(output, profile);
  const signedVault = signUidVault(vault, secret);

  return {
    output,
    data: out,
    modality: before.header.modality,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    removedKeys,
    replacedKeys,
    remappedUids,
    findings: before.findings,
    vault: signedVault,
  };
}

/**
 * Generates a realistic synthetic dcm2niix BIDS sidecar JSON payload containing both
 * MRI acquisition physics parameters and accidental PHI leaks for offline verification.
 */
export function buildSampleBidsSidecarJson(): string {
  return JSON.stringify(
    {
      Modality: "MR",
      MagneticFieldStrength: 3,
      ImagingFrequency: 123.258,
      Manufacturer: "SIEMENS",
      ManufacturersModelName: "MAGNETOM_Prisma",
      DeviceSerialNumber: "SN-44891",
      StationName: "MR3T-PRISMA-1",
      RepetitionTime: 2.3,
      EchoTime: 0.00298,
      InversionTime: 0.9,
      FlipAngle: 9,
      PhaseEncodingDirection: "j-",
      EffectiveEchoSpacing: 0.00051,
      SliceTiming: [0, 0.45, 0.1, 0.55],
      ConversionSoftware: "dcm2niix",
      ConversionSoftwareVersion: "v1.0.20241211",
      SeriesDescription: "T1_MPRAGE Patient Eleanor Vance SSN 123-45-6789",
      ProtocolName: "T1_MPRAGE_BRAIN_3D",
      PatientName: "Vance^Eleanor",
      PatientID: "MRN-88412",
      PatientBirthDate: "1932-08-14",
      InstitutionName: "Stanford Neuro Clinic",
      InstitutionAddress: "300 Pasteur Dr, Palo Alto, CA",
      ReferringPhysicianName: "Brooks^Emily^MD",
      AccessionNumber: "ACC-99410",
      AcquisitionDateTime: "2026-05-14T09:30:12.000000",
      StudyDate: "2026-05-14",
      StudyInstanceUID: "1.2.840.113619.2.55.3.604688119.868.12345",
      SeriesInstanceUID: "1.2.840.113619.2.55.3.604688119.868.12346",
    },
    null,
    2,
  );
}
