import {
  createEmptyVault,
  deriveDicomShiftDays,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface OmeXmlInspectResult {
  imageCount: number;
  experimenterCount: number;
  annotationCount: number;
  imageNames: string[];
  acquisitionDates: string[];
  dimensionOrder: string;
  pixelType: string;
  sizeX: number;
  sizeY: number;
  sizeZ: number;
  sizeC: number;
  sizeT: number;
}

export interface OmeXmlPhiFinding {
  region: "experimenter" | "image" | "annotation";
  key: string;
  severity: Severity;
  action: "replaced" | "date-shifted" | "scrubbed";
  maskedValue: string;
  detail: string;
}

export interface OmeXmlScanResult {
  header: OmeXmlInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: OmeXmlPhiFinding[];
}

export interface OmeXmlDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface OmeXmlDeidentifyResult {
  outputText: string;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findingsCount: number;
  modifiedFields: number;
  headerBefore: OmeXmlInspectResult;
  headerAfter: OmeXmlInspectResult;
  dimensionsPreserved: boolean;
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder();
const utf8Encoder = new TextEncoder();

const EXPERIMENTER_ATTR_RE =
  /\b(FirstName|MiddleName|LastName|Email|Institution|UserName)="([^"]*)"/gi;

function scrubOpts(profile: DicomProfile, shiftDays = 0) {
  return {
    profile,
    shiftDays,
    capAgeOver89: true,
    referenceYear: new Date().getUTCFullYear(),
  };
}

function isPlaceholder(val: string): boolean {
  const upper = val.trim().toUpperCase();
  return !upper || upper === "[REDACTED]" || upper === "ANONYMOUS" || upper === "[ANON]";
}

function isSafeDate(val: string): boolean {
  const t = val.trim();
  return !t || /^1900-01-01(?:T00:00:00(?:\.\d+)?Z?)?$/.test(t);
}

function hasPhiInImageName(name: string): boolean {
  const t = name.trim();
  if (!t || /^anon_image_\d+$/i.test(t) || isPlaceholder(t)) return false;
  if (/(?:19|20)\d{6}/.test(t)) return true;
  if (/(?:pat|subj|mrn|patient)/i.test(t)) return true;
  return false;
}

function transformIsoTimestamp(
  raw: string,
  profile: DicomProfile,
  shiftDays: number,
  seedSalt: string,
): string {
  const m = raw.trim().match(/^(\d{4})-(\d{2})-(\d{2})(.*)$/);
  if (!m) return raw;
  const compact = `${m[1]}${m[2]}${m[3]}`;
  const suffix = m[4] ?? "";
  if (profile === "retain-dates-shifted") {
    const shifted = shiftDicomDate(compact, shiftDays || deriveDicomShiftDays(seedSalt, compact));
    return `${shifted.slice(0, 4)}-${shifted.slice(4, 6)}-${shifted.slice(6, 8)}${suffix}`;
  }
  return `1900-01-01${suffix ? "T00:00:00Z" : ""}`;
}

/**
 * Checks whether a UTF-8 XML payload is an Open Microscopy Environment (OME-XML) metadata document.
 */
export function isOmeXmlText(text: string): boolean {
  const trimmed = text.trim();
  return /<(?:ome:)?OME\b/i.test(trimmed) && /<(?:ome:)?Pixels\b/i.test(trimmed);
}

export function isOmeXmlBytes(bytes: Uint8Array): boolean {
  return isOmeXmlText(utf8Decoder.decode(bytes));
}

function parseIntAttr(tag: string, name: string): number {
  const m = tag.match(new RegExp(`\\b${name}="(\\d+)"`, "i"));
  return m ? Number.parseInt(m[1] ?? "0", 10) : 0;
}

function parseStrAttr(tag: string, name: string): string {
  const m = tag.match(new RegExp(`\\b${name}="([^"]*)"`, "i"));
  return m ? (m[1] ?? "") : "";
}

/**
 * Inspects an OME-XML microscopy metadata payload and extracts Experimenter, Image, and Pixels metrics.
 */
export function inspectOmeXml(text: string): OmeXmlInspectResult {
  if (!isOmeXmlText(text)) {
    throw new Error("Invalid OME-XML payload: missing <OME> or <Pixels> element");
  }

  const imageMatches = [...text.matchAll(/<(?:ome:)?Image\b([^>]*)>/gi)];
  const expMatches = [...text.matchAll(/<(?:ome:)?Experimenter\b([^>]*)>/gi)];
  const annoMatches = [
    ...text.matchAll(
      /<(?:ome:)?(?:CommentAnnotation|XMLAnnotation|TimestampAnnotation)\b[\s\S]*?<\/(?:ome:)?(?:CommentAnnotation|XMLAnnotation|TimestampAnnotation)>/gi,
    ),
  ];
  const acqMatches = [
    ...text.matchAll(/<(?:ome:)?AcquisitionDate>([^<]*)<\/(?:ome:)?AcquisitionDate>/gi),
  ];
  const pixelsTag = text.match(/<(?:ome:)?Pixels\b([^>]*)>/i)?.[1] ?? "";

  const imageNames = imageMatches.map((m) => parseStrAttr(m[1] ?? "", "Name")).filter(Boolean);
  const acquisitionDates = acqMatches.map((m) => (m[1] ?? "").trim()).filter(Boolean);

  return {
    imageCount: imageMatches.length,
    experimenterCount: expMatches.length,
    annotationCount: annoMatches.length,
    imageNames,
    acquisitionDates,
    dimensionOrder: parseStrAttr(pixelsTag, "DimensionOrder"),
    pixelType: parseStrAttr(pixelsTag, "Type"),
    sizeX: parseIntAttr(pixelsTag, "SizeX"),
    sizeY: parseIntAttr(pixelsTag, "SizeY"),
    sizeZ: parseIntAttr(pixelsTag, "SizeZ") || 1,
    sizeC: parseIntAttr(pixelsTag, "SizeC") || 1,
    sizeT: parseIntAttr(pixelsTag, "SizeT") || 1,
  };
}

/**
 * Scans OME-XML metadata for PII in Experimenter attributes, Image names/acquisition dates,
 * and free-text Description/Annotation elements.
 */
export function scanOmeXml(text: string, profile: DicomProfile = "basic"): OmeXmlScanResult {
  const header = inspectOmeXml(text);
  const findings: OmeXmlPhiFinding[] = [];

  for (const expMatch of text.matchAll(/<(?:ome:)?Experimenter\b([^>]*)>/gi)) {
    const attrs = expMatch[1] ?? "";
    for (const attr of attrs.matchAll(EXPERIMENTER_ATTR_RE)) {
      const key = attr[1] ?? "";
      const val = attr[2] ?? "";
      if (!isPlaceholder(val)) {
        findings.push({
          region: "experimenter",
          key,
          severity: /email|lastname|firstname|username/i.test(key) ? "critical" : "high",
          action: "replaced",
          maskedValue: maskDicomValue(val),
          detail: `OME Experimenter ${key} personal identifier`,
        });
      }
    }
  }

  for (const imgName of header.imageNames) {
    if (hasPhiInImageName(imgName)) {
      findings.push({
        region: "image",
        key: "Name",
        severity: "high",
        action: "replaced",
        maskedValue: maskDicomValue(imgName),
        detail: "OME Image Name embeds patient/date identifier",
      });
    }
  }

  for (const acq of header.acquisitionDates) {
    if (!isSafeDate(acq)) {
      findings.push({
        region: "image",
        key: "AcquisitionDate",
        severity: profile === "retain-dates-shifted" ? "medium" : "high",
        action: profile === "retain-dates-shifted" ? "date-shifted" : "replaced",
        maskedValue: maskDicomValue(acq),
        detail: "OME Image AcquisitionDate timestamp",
      });
    }
  }

  for (const textBlock of text.matchAll(
    /<(?:ome:)?(Description|Value)>([\s\S]*?)<\/(?:ome:)?\1>/gi,
  )) {
    const inner = textBlock[2] ?? "";
    const { scrubbed } = scrubDicomNarrativeText(inner, scrubOpts(profile));
    if (scrubbed !== inner) {
      findings.push({
        region: "annotation",
        key: textBlock[1] ?? "Description",
        severity: "high",
        action: "scrubbed",
        maskedValue: maskDicomValue(inner.trim()),
        detail: `Free-text PHI inside OME <${textBlock[1]}> element`,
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
 * De-identifies OME-XML microscopy metadata while preserving `<Pixels>` dimensions,
 * channel counts, pixel types, and optical instrument definitions.
 */
export function deidentifyOmeXml(
  text: string,
  options: OmeXmlDeidentifyOptions = {},
): OmeXmlDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-omexml-secret";
  const vault: UidVaultData = options.vault
    ? {
        ...options.vault,
        uidMap: { ...options.vault.uidMap },
        dateShifts: { ...options.vault.dateShifts },
      }
    : createEmptyVault(profile);

  const beforeScan = scanOmeXml(text, profile);
  const shiftDays = deriveDicomShiftDays(secret, beforeScan.header.imageNames[0] || "omexml-study");
  let modifiedFields = 0;

  // 1. Scrub <Experimenter ...> attributes
  let out = text.replace(
    /<((?:ome:)?Experimenter)\b([^>]*)>/gi,
    (full, tag: string, attrs: string) => {
      const updatedAttrs = attrs.replace(EXPERIMENTER_ATTR_RE, (pair, key: string, val: string) => {
        if (isPlaceholder(val)) return pair;
        modifiedFields++;
        return `${key}="[REDACTED]"`;
      });
      return updatedAttrs === attrs ? full : `<${tag}${updatedAttrs}>`;
    },
  );

  // 2. Scrub <Image Name="..."> when PHI-bearing
  let imageCounter = 0;
  out = out.replace(/<((?:ome:)?Image)\b([^>]*)>/gi, (full, tag: string, attrs: string) => {
    const updatedAttrs = attrs.replace(/\bName="([^"]*)"/i, (pair, val: string) => {
      if (!hasPhiInImageName(val)) return pair;
      imageCounter++;
      modifiedFields++;
      return `Name="anon_image_${imageCounter}"`;
    });
    return updatedAttrs === attrs ? full : `<${tag}${updatedAttrs}>`;
  });

  // 3. Transform <AcquisitionDate>...</AcquisitionDate>
  out = out.replace(
    /<((?:ome:)?AcquisitionDate)>([^<]*)<\/(?:ome:)?AcquisitionDate>/gi,
    (full, tag: string, val: string) => {
      if (isSafeDate(val)) return full;
      modifiedFields++;
      const next = transformIsoTimestamp(val, profile, shiftDays, "omexml");
      return `<${tag}>${next}</${tag}>`;
    },
  );

  // 4. Scrub free-text <Description> and annotation <Value> elements
  out = out.replace(
    /<((?:ome:)?(?:Description|Value))>([\s\S]*?)<\/((?:ome:)?(?:Description|Value))>/gi,
    (full, openTag: string, inner: string, closeTag: string) => {
      const { scrubbed } = scrubDicomNarrativeText(inner, scrubOpts(profile, shiftDays));
      if (scrubbed === inner) return full;
      modifiedFields++;
      return `<${openTag}>${scrubbed}</${closeTag}>`;
    },
  );

  const afterScan = scanOmeXml(out, profile);
  const finalizedVault = signUidVault(vault, secret);

  const dimensionsPreserved =
    beforeScan.header.sizeX === afterScan.header.sizeX &&
    beforeScan.header.sizeY === afterScan.header.sizeY &&
    beforeScan.header.sizeZ === afterScan.header.sizeZ &&
    beforeScan.header.sizeC === afterScan.header.sizeC &&
    beforeScan.header.sizeT === afterScan.header.sizeT &&
    beforeScan.header.dimensionOrder === afterScan.header.dimensionOrder &&
    beforeScan.header.pixelType === afterScan.header.pixelType;

  return {
    outputText: out,
    scoreBefore: beforeScan.score,
    scoreAfter: afterScan.score,
    gradeAfter: afterScan.grade,
    findingsCount: beforeScan.findings.length,
    modifiedFields,
    headerBefore: beforeScan.header,
    headerAfter: afterScan.header,
    dimensionsPreserved,
    vault: finalizedVault,
  };
}

/**
 * Generates a synthetic OME-XML microscopy metadata sample with Experimenter PII,
 * AcquisitionDate, Image Name, and clinical Description alongside Pixels geometry.
 */
export function buildSampleOmeXmlText(): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<OME xmlns="http://www.openmicroscopy.org/Schemas/OME/2016-06">',
    '  <Experimenter ID="Experimenter:0" FirstName="Elena" LastName="Rostova" Email="elena.rostova@pathology.example.org" Institution="St. Jude Pathology Core" UserName="erostova"/>',
    '  <Image ID="Image:0" Name="pat_884210_20250412_biopsy">',
    "    <AcquisitionDate>2025-04-12T14:22:09Z</AcquisitionDate>",
    "    <Description>Patient: Elena Rostova (MRN-884210), DOB 1931-05-14, Age 94, 40x confocal HER2 scan</Description>",
    '    <Pixels ID="Pixels:0" DimensionOrder="XYCZT" Type="uint16" SizeX="1024" SizeY="1024" SizeZ="16" SizeC="3" SizeT="1" PhysicalSizeX="0.25" PhysicalSizeY="0.25">',
    '      <Channel ID="Channel:0" Name="DAPI" SamplesPerPixel="1"/>',
    '      <Channel ID="Channel:1" Name="FITC" SamplesPerPixel="1"/>',
    '      <Channel ID="Channel:2" Name="TRITC" SamplesPerPixel="1"/>',
    "    </Pixels>",
    "  </Image>",
    "  <StructuredAnnotations>",
    '    <CommentAnnotation ID="Annotation:0">',
    "      <Value>Physician: Dr. Marcus Vance · DOB: 1931-05-14</Value>",
    "    </CommentAnnotation>",
    "  </StructuredAnnotations>",
    "</OME>",
  ].join("\n");
}

export function buildSampleOmeXmlBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleOmeXmlText());
}
