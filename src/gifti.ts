import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  sha256HexBytes,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface GiftiHeaderInspectResult {
  version: string;
  numberOfDataArrays: number;
  dataArrayCount: number;
  metadataCount: number;
  intents: string[];
  anatomicalStructurePrimary?: string;
  anatomicalStructureSecondary?: string;
  geometricType?: string;
  topologicalType?: string;
  meshPayloadBytes: number;
  meshSha256: string;
}

export interface GiftiPhiFinding {
  region: "xml-comment" | "metadata";
  key: string;
  severity: Severity;
  action: "stripped" | "removed" | "replaced" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface GiftiScanResult {
  header: GiftiHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: GiftiPhiFinding[];
}

export interface GiftiDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface GiftiDeidentifyResult {
  outputText: string;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  removedEntries: number;
  remappedUids: number;
  strippedComments: number;
  findings: GiftiPhiFinding[];
  meshSha256Before: string;
  meshSha256After: string;
  meshPayloadPreserved: boolean;
  vault: UidVaultData;
}

const utf8Encoder = new TextEncoder();

const GIFTI_UID_KEYS = new Set([
  "studyinstanceuid",
  "seriesinstanceuid",
  "sopinstanceuid",
  "frameofreferenceuid",
  "uniqueid",
]);

const GIFTI_DATE_KEYS = new Set([
  "date",
  "studydate",
  "seriesdate",
  "acquisitiondate",
  "creationdate",
  "patientbirthdate",
  "dob",
]);

const GIFTI_DIRECT_PHI_KEYS = new Set([
  "username",
  "subjectid",
  "participantid",
  "patientname",
  "patientid",
  "patientsex",
  "patientage",
  "surfaceid",
  "institutionname",
  "institutionaddress",
  "operatorsname",
  "performingphysicianname",
  "referringphysicianname",
  "studyid",
  "accessionnumber",
]);

const GIFTI_NARRATIVE_OR_PATH_KEYS = new Set([
  "provenance",
  "commandline",
  "history",
  "description",
  "comments",
  "comment",
]);

const GIFTI_PRESERVED_KEYS = new Set([
  "anatomicalstructureprimary",
  "anatomicalstructuresecondary",
  "geometrictype",
  "topologicaltype",
  "encoding",
  "endian",
  "datatype",
  "intent",
  "name",
  "timeslice",
  "timesliceunit",
  "vertexcount",
  "facecount",
]);

const UNIX_OR_WIN_USER_PATH_RE =
  /(?:\/(?:home|Users)\/[A-Za-z0-9._-]+(?:\/[^\s<]+)*|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+(?:\\[^\s<]+)*)/g;

function unwrapXmlText(raw: string): { isCdata: boolean; value: string } {
  const trimmed = raw.trim();
  const cdata = trimmed.match(/^<!\[CDATA\[([\s\S]*)\]\]>$/);
  if (cdata) {
    return { isCdata: true, value: cdata[1] ?? "" };
  }
  return {
    isCdata: false,
    value: raw
      .replaceAll("&lt;", "<")
      .replaceAll("&gt;", ">")
      .replaceAll("&quot;", '"')
      .replaceAll("&apos;", "'")
      .replaceAll("&amp;", "&")
      .trim(),
  };
}

function wrapXmlText(value: string, asCdata: boolean): string {
  if (asCdata) {
    return `<![CDATA[${value.replaceAll("]]>", "]]]]><![CDATA[>")}]]>`;
  }
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function isAlreadySafeGiftiValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    trimmed === "[REDACTED]" ||
    trimmed === "ANONYMOUS" ||
    trimmed === "19000101" ||
    /^2\.25\.\d+$/.test(trimmed) ||
    /^\[[A-Z0-9_]+\]$/.test(trimmed)
  );
}

/**
 * Returns true if the supplied text looks like a GIfTI surface geometry XML document.
 */
export function isGiftiText(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<GIFTI\b/i.test(trimmed) && (/<DataArray\b/i.test(trimmed) || /<MetaData\b/i.test(trimmed))
  );
}

function extractMeshFingerprint(text: string): { bytes: number; sha256: string } {
  const parts: string[] = [];
  const dataRe = /<Data\b[^>]*>([\s\S]*?)<\/Data>/gi;
  for (;;) {
    const m = dataRe.exec(text);
    if (!m) break;
    parts.push((m[1] ?? "").trim());
  }
  const matrixRe =
    /<CoordinateSystemTransformMatrix\b[^>]*>([\s\S]*?)<\/CoordinateSystemTransformMatrix>/gi;
  for (;;) {
    const m = matrixRe.exec(text);
    if (!m) break;
    parts.push((m[1] ?? "").trim());
  }
  const labelRe = /<LabelTable\b[^>]*>([\s\S]*?)<\/LabelTable>/gi;
  for (;;) {
    const m = labelRe.exec(text);
    if (!m) break;
    parts.push((m[1] ?? "").trim());
  }
  const joined = parts.join("\n---\n");
  const bytes = utf8Encoder.encode(joined);
  return {
    bytes: bytes.length,
    sha256: sha256HexBytes(bytes),
  };
}

/**
 * Inspects GIfTI XML header attributes, anatomical surface metadata, and binary/text mesh digest.
 */
export function inspectGifti(text: string): GiftiHeaderInspectResult {
  if (!isGiftiText(text)) {
    throw new Error("Input does not contain a valid GIfTI (<GIFTI>) XML surface document.");
  }

  const rootAttrs = text.match(/<GIFTI\b([^>]*)>/i)?.[1] ?? "";
  const version = rootAttrs.match(/\bVersion\s*=\s*["']([^"']+)["']/i)?.[1] ?? "1.0";
  const declaredArrays = Number(
    rootAttrs.match(/\bNumberOfDataArrays\s*=\s*["'](\d+)["']/i)?.[1] ?? "0",
  );

  const intents: string[] = [];
  const daRe = /<DataArray\b([^>]*)>/gi;
  let dataArrayCount = 0;
  for (;;) {
    const m = daRe.exec(text);
    if (!m) break;
    dataArrayCount += 1;
    const intent = (m[1] ?? "").match(/\bIntent\s*=\s*["']([^"']+)["']/i)?.[1];
    if (intent && !intents.includes(intent)) {
      intents.push(intent);
    }
  }

  const mdPairs = new Map<string, string>();
  let metadataCount = 0;
  const mdRe = /<MD\b[^>]*>\s*<Name>([\s\S]*?)<\/Name>\s*<Value>([\s\S]*?)<\/Value>\s*<\/MD>/gi;
  for (;;) {
    const m = mdRe.exec(text);
    if (!m) break;
    metadataCount += 1;
    const key = unwrapXmlText(m[1] ?? "").value;
    const val = unwrapXmlText(m[2] ?? "").value;
    if (key && !mdPairs.has(key.toLowerCase())) {
      mdPairs.set(key.toLowerCase(), val);
    }
  }

  const mesh = extractMeshFingerprint(text);
  return {
    version,
    numberOfDataArrays: declaredArrays || dataArrayCount,
    dataArrayCount,
    metadataCount,
    intents,
    anatomicalStructurePrimary: mdPairs.get("anatomicalstructureprimary"),
    anatomicalStructureSecondary: mdPairs.get("anatomicalstructuresecondary"),
    geometricType: mdPairs.get("geometrictype"),
    topologicalType: mdPairs.get("topologicaltype"),
    meshPayloadBytes: mesh.bytes,
    meshSha256: mesh.sha256,
  };
}

function classifyGiftiMdEntry(
  key: string,
  val: string,
  allowShiftedDates: boolean,
  profile: DicomProfile,
): { severity: Severity; kind: "uid" | "date" | "direct" | "narrative" } | null {
  const lower = key.toLowerCase().trim();
  if (!val || isAlreadySafeGiftiValue(val) || GIFTI_PRESERVED_KEYS.has(lower)) {
    return null;
  }

  if (GIFTI_UID_KEYS.has(lower) || lower.endsWith("uid")) {
    return { severity: "high", kind: "uid" };
  }

  if (GIFTI_DATE_KEYS.has(lower)) {
    const isBirth = lower === "patientbirthdate" || lower === "dob";
    if (!isBirth && allowShiftedDates) {
      return null;
    }
    return { severity: isBirth ? "critical" : "medium", kind: "date" };
  }

  if (GIFTI_DIRECT_PHI_KEYS.has(lower)) {
    const crit = lower === "patientname" || lower === "patientid" || lower === "subjectid";
    return { severity: crit ? "critical" : "high", kind: "direct" };
  }

  if (GIFTI_NARRATIVE_OR_PATH_KEYS.has(lower)) {
    const hasPath = UNIX_OR_WIN_USER_PATH_RE.test(val);
    UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
    const { scrubbed } = scrubDicomNarrativeText(val, {
      profile,
      shiftDays: 0,
      capAgeOver89: true,
      referenceYear: 2026,
    });
    if (hasPath || scrubbed !== val) {
      return { severity: "high", kind: "narrative" };
    }
    return null;
  }

  if (UNIX_OR_WIN_USER_PATH_RE.test(val)) {
    UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
    return { severity: "high", kind: "narrative" };
  }
  UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;

  return null;
}

/**
 * Scans GIfTI surface metadata (`<MD>`) and XML comments for unredacted patient, operator, path, or UID PHI.
 */
export function scanGifti(text: string, profile: DicomProfile = "basic"): GiftiScanResult {
  const header = inspectGifti(text);
  const findings: GiftiPhiFinding[] = [];

  const commentRe = /<!--([\s\S]*?)-->/g;
  for (;;) {
    const m = commentRe.exec(text);
    if (!m) break;
    const body = (m[1] ?? "").trim();
    if (!body) continue;
    const { scrubbed } = scrubDicomNarrativeText(body, {
      profile,
      shiftDays: 0,
      capAgeOver89: true,
      referenceYear: 2026,
    });
    UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
    const hasUserPath = UNIX_OR_WIN_USER_PATH_RE.test(body);
    UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
    if (
      hasUserPath ||
      scrubbed !== body ||
      /\b(patient|subject|mrn|dob|studyuid|user)\b/i.test(body)
    ) {
      findings.push({
        region: "xml-comment",
        key: "comment",
        severity: "medium",
        action: "stripped",
        maskedValue: maskDicomValue(body),
        detail: "XML comment containing subject/path provenance",
      });
    }
  }

  const mdEntries: Array<{ key: string; val: string }> = [];
  const mdRe = /<MD\b[^>]*>\s*<Name>([\s\S]*?)<\/Name>\s*<Value>([\s\S]*?)<\/Value>\s*<\/MD>/gi;
  for (;;) {
    const m = mdRe.exec(text);
    if (!m) break;
    mdEntries.push({
      key: unwrapXmlText(m[1] ?? "").value,
      val: unwrapXmlText(m[2] ?? "").value,
    });
  }

  const hasNonDatePhi =
    findings.length > 0 ||
    mdEntries.some(({ key, val }) => {
      const cls = classifyGiftiMdEntry(key, val, false, profile);
      return cls !== null && cls.kind !== "date";
    });
  const allowShiftedDates = profile === "retain-dates-shifted" && !hasNonDatePhi;

  for (const { key, val } of mdEntries) {
    const cls = classifyGiftiMdEntry(key, val, allowShiftedDates, profile);
    if (!cls) continue;
    findings.push({
      region: "metadata",
      key,
      severity: cls.severity,
      action:
        cls.kind === "uid" ? "uid-remapped" : cls.kind === "date" ? "date-shifted" : "replaced",
      maskedValue: maskDicomValue(val),
      detail: `GIfTI metadata <MD> '${key}' leaks subject/provenance identifier`,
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
 * De-identifies GIfTI (.gii) cortical surface XML files while preserving all `<Data>`,
 * `<CoordinateSystemTransformMatrix>`, `<LabelTable>`, and anatomical surface metadata bit-for-bit.
 */
export function deidentifyGifti(
  text: string,
  options: GiftiDeidentifyOptions = {},
): GiftiDeidentifyResult {
  const profile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-gifti-key";
  const vault: UidVaultData = options.vault
    ? {
        ...options.vault,
        uidMap: { ...options.vault.uidMap },
        dateShifts: { ...options.vault.dateShifts },
      }
    : createEmptyVault(profile);

  const before = scanGifti(text, profile);
  const findings: GiftiPhiFinding[] = [];
  let strippedComments = 0;
  let removedEntries = 0;
  let remappedUids = 0;

  let subjectKey = "gifti-subject";
  const subjMatch = text.match(
    /<Name>\s*(?:<!\[CDATA\[)?\s*(?:SubjectID|PatientID|PatientName)\s*(?:\]\]>)?\s*<\/Name>\s*<Value>([\s\S]*?)<\/Value>/i,
  );
  if (subjMatch?.[1]) {
    const unwrapped = unwrapXmlText(subjMatch[1]).value;
    if (unwrapped) subjectKey = unwrapped;
  }
  const shiftDays = deriveDicomShiftDays(secret, subjectKey);
  vault.dateShifts[subjectKey] = shiftDays;

  // 1. Strip XML comments that leak PHI/user paths
  let outputText = text.replace(/<!--([\s\S]*?)-->\r?\n?/g, (full, body: string) => {
    const trimmed = body.trim();
    const { scrubbed } = scrubDicomNarrativeText(trimmed, {
      profile,
      shiftDays,
      capAgeOver89: true,
      referenceYear: 2026,
    });
    UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
    const hasUserPath = UNIX_OR_WIN_USER_PATH_RE.test(trimmed);
    UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
    if (
      hasUserPath ||
      scrubbed !== trimmed ||
      /\b(patient|subject|mrn|dob|studyuid|user)\b/i.test(trimmed)
    ) {
      strippedComments += 1;
      findings.push({
        region: "xml-comment",
        key: "comment",
        severity: "medium",
        action: "stripped",
        maskedValue: maskDicomValue(trimmed),
        detail: "Stripped PHI/provenance XML comment",
      });
      return "";
    }
    return full;
  });

  // 2. Scrub <MD><Name>...</Name><Value>...</Value></MD> while preserving structural XML tags and mesh data
  const mdRe = /(<MD\b[^>]*>\s*<Name>([\s\S]*?)<\/Name>\s*<Value>)([\s\S]*?)(<\/Value>\s*<\/MD>)/gi;
  outputText = outputText.replace(
    mdRe,
    (_full, prefix: string, rawName: string, rawVal: string, suffix: string) => {
      const key = unwrapXmlText(rawName).value;
      const { isCdata, value: val } = unwrapXmlText(rawVal);
      const cls = classifyGiftiMdEntry(key, val, false, profile);
      if (!cls) {
        return `${prefix}${rawVal}${suffix}`;
      }

      let newValue = "[REDACTED]";
      let action: GiftiPhiFinding["action"] = "replaced";

      if (cls.kind === "uid") {
        const mapped = vault.uidMap[val] ?? deriveDicomUid(secret, val);
        vault.uidMap[val] = mapped;
        newValue = mapped;
        action = "uid-remapped";
        remappedUids += 1;
      } else if (cls.kind === "date") {
        const isBirth = key.toLowerCase() === "patientbirthdate" || key.toLowerCase() === "dob";
        if (!isBirth && profile === "retain-dates-shifted") {
          const compact = val.replaceAll("-", "").slice(0, 8);
          newValue = /^\d{8}$/.test(compact)
            ? shiftDicomDate(compact, shiftDays, false)
            : "[REDACTED]";
          action = "date-shifted";
        } else {
          newValue = isBirth ? "19000101" : "[REDACTED]";
          action = "removed";
          removedEntries += 1;
        }
      } else if (cls.kind === "narrative") {
        UNIX_OR_WIN_USER_PATH_RE.lastIndex = 0;
        const cleanedPath = val.replace(UNIX_OR_WIN_USER_PATH_RE, "[REDACTED_PATH]");
        const { scrubbed } = scrubDicomNarrativeText(cleanedPath, {
          profile,
          shiftDays,
          capAgeOver89: true,
          referenceYear: 2026,
        });
        newValue = scrubbed;
        action = "replaced";
        removedEntries += 1;
      } else {
        newValue = key.toLowerCase() === "patientname" ? "ANONYMOUS" : "[REDACTED]";
        action = "removed";
        removedEntries += 1;
      }

      findings.push({
        region: "metadata",
        key,
        severity: cls.severity,
        action,
        maskedValue: maskDicomValue(val),
        detail: `De-identified GIfTI <MD> '${key}'`,
      });
      return `${prefix}${wrapXmlText(newValue, isCdata)}${suffix}`;
    },
  );

  const after = scanGifti(outputText, profile);
  const signedVault = signUidVault(vault, secret);

  return {
    outputText,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    removedEntries,
    remappedUids,
    strippedComments,
    findings,
    meshSha256Before: before.header.meshSha256,
    meshSha256After: after.header.meshSha256,
    meshPayloadPreserved: before.header.meshSha256 === after.header.meshSha256,
    vault: signedVault,
  };
}

/**
 * Generates a synthetic GIfTI 1.0 cortical pial surface XML fixture with vertex/triangle arrays
 * and leaked subject/provenance metadata for offline testing and demos.
 */
export function buildSampleGifti(): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE GIFTI SYSTEM "http://www.nitrc.org/frs/download.php/1594/gifti.dtd">
<!-- Generated for Subject sub-09412 (Patient Alice Nguyen, DOB 19820419) at /Users/jdoe/mri/lh.pial -->
<GIFTI Version="1.0" NumberOfDataArrays="2">
  <MetaData>
    <MD><Name><![CDATA[SubjectID]]></Name><Value><![CDATA[SUBJ-09412]]></Value></MD>
    <MD><Name><![CDATA[PatientName]]></Name><Value><![CDATA[Nguyen^Alice]]></Value></MD>
    <MD><Name><![CDATA[StudyInstanceUID]]></Name><Value><![CDATA[1.2.840.113619.2.55.3.604688119.868.1234]]></Value></MD>
    <MD><Name><![CDATA[Date]]></Name><Value><![CDATA[20260415]]></Value></MD>
    <MD><Name><![CDATA[UserName]]></Name><Value><![CDATA[jdoe]]></Value></MD>
    <MD><Name><![CDATA[Provenance]]></Name><Value><![CDATA[mris_convert /Users/jdoe/freesurfer/sub-09412/surf/lh.pial lh.pial.gii]]></Value></MD>
  </MetaData>
  <LabelTable>
    <Label Key="0" Red="0.50" Green="0.50" Blue="0.50" Alpha="1.0">cortex</Label>
  </LabelTable>
  <DataArray Intent="NIFTI_INTENT_POINTSET" DataType="NIFTI_TYPE_FLOAT32" ArrayIndexingOrder="RowMajorOrder" Dimensionality="2" Dim0="4" Dim1="3" Encoding="ASCII" Endian="LittleEndian" ExternalFileName="" ExternalFileOffset="0">
    <MetaData>
      <MD><Name><![CDATA[AnatomicalStructurePrimary]]></Name><Value><![CDATA[CortexLeft]]></Value></MD>
      <MD><Name><![CDATA[GeometricType]]></Name><Value><![CDATA[Pial]]></Value></MD>
    </MetaData>
    <CoordinateSystemTransformMatrix>
      <DataSpace>NIFTI_XFORM_TALAIRACH</DataSpace>
      <TransformedSpace>NIFTI_XFORM_TALAIRACH</TransformedSpace>
      <MatrixData>1.0 0.0 0.0 0.0  0.0 1.0 0.0 0.0  0.0 0.0 1.0 0.0  0.0 0.0 0.0 1.0</MatrixData>
    </CoordinateSystemTransformMatrix>
    <Data>0.0 0.0 0.0  12.5 0.0 0.0  0.0 14.0 0.0  0.0 0.0 9.5</Data>
  </DataArray>
  <DataArray Intent="NIFTI_INTENT_TRIANGLE" DataType="NIFTI_TYPE_INT32" ArrayIndexingOrder="RowMajorOrder" Dimensionality="2" Dim0="2" Dim1="3" Encoding="ASCII" Endian="LittleEndian" ExternalFileName="" ExternalFileOffset="0">
    <MetaData>
      <MD><Name><![CDATA[TopologicalType]]></Name><Value><![CDATA[Closed]]></Value></MD>
    </MetaData>
    <Data>0 1 2  0 1 3</Data>
  </DataArray>
</GIFTI>`;
}
