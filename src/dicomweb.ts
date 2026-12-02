import {
  base64ToBytes,
  bytesToBase64,
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import {
  DEVICE_RETAIN_TAGS,
  NARRATIVE_TEXT_TAGS,
  SHIFT_DATE_TAGS,
  computeScanScore,
  maskDicomValue,
} from "./deidentify.js";
import { decodeDicomText, parseDicomPart10, parseSequenceItems } from "./dicom-binary.js";
import { DICOM_RULE_BY_TAG, isPrivateGroup, lookupTagName } from "./dictionary.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import type {
  DicomDeidentifyOptions,
  DicomElement,
  DicomFileScanResult,
  DicomPhiFinding,
  DicomProfile,
  UidVaultData,
} from "./types.js";

export interface DicomWebPersonName {
  Alphabetic?: string;
  Ideographic?: string;
  Phonetic?: string;
}

export type DicomWebValueItem =
  | string
  | number
  | boolean
  | null
  | DicomWebPersonName
  | DicomWebDataset;

export interface DicomWebAttribute {
  vr: string;
  Value?: DicomWebValueItem[];
  BulkDataURI?: string;
  InlineBinary?: string;
}

export type DicomWebDataset = Record<string, DicomWebAttribute>;

export interface DicomWebScanResult {
  datasetCount: number;
  patientIdentityRemoved: boolean;
  score: number;
  grade: DicomFileScanResult["grade"];
  findings: DicomPhiFinding[];
  datasets: Array<{
    index: number;
    modality: string;
    patientIdentityRemoved: boolean;
    score: number;
    grade: DicomFileScanResult["grade"];
    findings: DicomPhiFinding[];
  }>;
}

export interface DicomWebDeidentifyResult {
  output: string;
  data: DicomWebDataset | DicomWebDataset[];
  datasetCount: number;
  scoreBefore: number;
  scoreAfter: number;
  removedTags: number;
  modifiedTags: number;
  remappedUids: number;
  findings: DicomPhiFinding[];
  vault: UidVaultData;
}

function parseHexTag8(
  key: string,
): { group: number; element: number; tagColon: string } | undefined {
  if (!/^[0-9A-Fa-f]{8}$/.test(key)) return undefined;
  const upper = key.toUpperCase();
  const gHex = upper.slice(0, 4);
  const eHex = upper.slice(4, 8);
  return {
    group: Number.parseInt(gHex, 16),
    element: Number.parseInt(eHex, 16),
    tagColon: `${gHex},${eHex}`,
  };
}

function toHexTag8(tagColon: string): string {
  return tagColon.replace(",", "").toUpperCase();
}

function isSingleDicomWebDataset(value: unknown): value is DicomWebDataset {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  let validAttrCount = 0;
  for (const [key, attr] of Object.entries(value as Record<string, unknown>)) {
    if (!/^[0-9A-Fa-f]{8}$/.test(key)) continue;
    if (
      attr &&
      typeof attr === "object" &&
      !Array.isArray(attr) &&
      typeof (attr as DicomWebAttribute).vr === "string" &&
      (attr as DicomWebAttribute).vr.length === 2
    ) {
      validAttrCount += 1;
    }
  }
  return validAttrCount > 0;
}

/**
 * Returns true if the value or JSON string conforms to the DICOMweb PS3.18 JSON model
 * (either a single 8-hex-keyed dataset object or a non-empty QIDO-RS dataset array).
 */
export function isDicomWebJson(input: unknown): boolean {
  let parsed: unknown = input;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return false;
    }
  }
  if (Array.isArray(parsed)) {
    return parsed.length > 0 && parsed.every((item) => isSingleDicomWebDataset(item));
  }
  return isSingleDicomWebDataset(parsed);
}

function extractValueText(attr: DicomWebAttribute): string {
  if (attr.BulkDataURI) return attr.BulkDataURI;
  if (!Array.isArray(attr.Value) || attr.Value.length === 0) return "";
  return attr.Value.map((item) => {
    if (item === null || item === undefined) return "";
    if (typeof item === "string" || typeof item === "number" || typeof item === "boolean") {
      return String(item);
    }
    const pn = item as DicomWebPersonName;
    if (
      typeof pn.Alphabetic === "string" ||
      typeof pn.Ideographic === "string" ||
      typeof pn.Phonetic === "string"
    ) {
      return [pn.Alphabetic, pn.Ideographic, pn.Phonetic].filter(Boolean).join("=");
    }
    return "<dataset>";
  })
    .filter(Boolean)
    .join("\\");
}

function isAlreadySafeWebValue(
  tagColon: string,
  rawText: string,
  patientIdentityRemoved: boolean,
): boolean {
  const clean = rawText.trim();
  if (!clean) return true;
  if (clean === "ANONYMOUS" || /^\[REDACTED_[A-Z0-9_]+\]$/.test(clean)) return true;
  if (tagColon === "0010,0030" && clean === "19000101" && patientIdentityRemoved) return true;
  if (clean.startsWith("2.25.") && patientIdentityRemoved) return true;
  return false;
}

const BINARY_VRS = new Set(["OB", "OW", "OD", "OF", "OL", "UN"]);

function elementsToDicomWeb(
  elements: DicomElement[],
  implicitVr: boolean,
  littleEndian: boolean,
): DicomWebDataset {
  const ds: DicomWebDataset = {};
  for (const el of elements) {
    const key = toHexTag8(el.tag);
    if (el.vr === "SQ") {
      const items = parseSequenceItems(el.rawValue, implicitVr, littleEndian) ?? [];
      ds[key] = {
        vr: "SQ",
        Value: items.map((seqEls) => elementsToDicomWeb(seqEls, implicitVr, littleEndian)),
      };
      continue;
    }
    if (BINARY_VRS.has(el.vr)) {
      ds[key] = {
        vr: el.vr,
        InlineBinary: bytesToBase64(el.rawValue),
      };
      continue;
    }
    const text = decodeDicomText(el.rawValue, el.vr).trim();
    if (!text) {
      ds[key] = { vr: el.vr };
      continue;
    }
    if (el.vr === "PN") {
      ds[key] = {
        vr: "PN",
        Value: text.split("\\").map((part) => {
          const [Alphabetic, Ideographic, Phonetic] = part.split("=");
          return {
            ...(Alphabetic ? { Alphabetic } : {}),
            ...(Ideographic ? { Ideographic } : {}),
            ...(Phonetic ? { Phonetic } : {}),
          };
        }),
      };
      continue;
    }
    if (el.vr === "IS" || el.vr === "DS") {
      ds[key] = {
        vr: el.vr,
        Value: text.split("\\").map((n) => {
          const num = Number(n);
          return Number.isFinite(num) ? num : n;
        }),
      };
      continue;
    }
    ds[key] = {
      vr: el.vr,
      Value: text.split("\\"),
    };
  }
  return ds;
}

/**
 * Serializes a binary DICOM Part 10 buffer into a PS3.18 DICOMweb JSON dataset object.
 */
export function toDicomWebJson(input: Uint8Array): DicomWebDataset {
  const parsed = parseDicomPart10(input);
  const implicitVr = parsed.transferSyntaxUid === "1.2.840.10008.1.2";
  const littleEndian = parsed.transferSyntaxUid !== "1.2.840.10008.1.2.2";
  return elementsToDicomWeb(parsed.elements, implicitVr, littleEndian);
}

function normalizeWebInput(input: string | DicomWebDataset | DicomWebDataset[]): {
  isArray: boolean;
  datasets: DicomWebDataset[];
} {
  let parsed: unknown = input;
  if (typeof input === "string") {
    parsed = JSON.parse(input);
  }
  if (Array.isArray(parsed)) {
    if (!parsed.every((item) => isSingleDicomWebDataset(item))) {
      throw new Error(
        "Invalid DICOMweb JSON array: each item must contain 8-hex PS3.18 attributes.",
      );
    }
    return { isArray: true, datasets: parsed };
  }
  if (!isSingleDicomWebDataset(parsed)) {
    throw new Error("Invalid DICOMweb JSON dataset: expected 8-hex PS3.18 attribute keys.");
  }
  return { isArray: false, datasets: [parsed] };
}

function getWebAttrText(ds: DicomWebDataset, hex8: string): string {
  const attr = ds[hex8] ?? ds[hex8.toLowerCase()];
  return attr ? extractValueText(attr).trim() : "";
}

function scanDatasetRecursive(
  ds: DicomWebDataset,
  profile: DicomProfile,
  keepPrivate: boolean,
  patientIdentityRemoved: boolean,
  findings: DicomPhiFinding[],
  seqPrefix?: string,
): void {
  for (const key of Object.keys(ds).sort()) {
    const attr = ds[key];
    if (!attr || typeof attr !== "object") continue;
    const tagInfo = parseHexTag8(key);
    if (!tagInfo) continue;

    if (tagInfo.tagColon === "7FE0,0010") {
      continue;
    }

    if (isPrivateGroup(tagInfo.group)) {
      if (keepPrivate) continue;
      const preview =
        extractValueText(attr) ||
        (attr.InlineBinary ? `<${base64ToBytes(attr.InlineBinary).length}B>` : "");
      findings.push({
        tag: tagInfo.tagColon,
        tagName: lookupTagName(tagInfo.tagColon, tagInfo.group),
        vr: attr.vr,
        severity: "high",
        action: "X",
        maskedValue: maskDicomValue(preview),
        proposedReplacement: "<removed>",
        regulationRef: "DICOM PS3.15 Odd-Group Private Tag Stripping",
        isPrivate: true,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      continue;
    }

    if (NARRATIVE_TEXT_TAGS.has(tagInfo.tagColon)) {
      const rawNarrative = extractValueText(attr);
      if (rawNarrative) {
        const scrubbedRes = scrubDicomNarrativeText(rawNarrative, {
          profile,
          shiftDays: 0,
          capAgeOver89: true,
          referenceYear: 2026,
        });
        if (
          scrubbedRes.matchedLabels.length > 0 &&
          !(
            profile === "retain-dates-shifted" &&
            patientIdentityRemoved &&
            scrubbedRes.matchedLabels.every((l) => l === "date")
          )
        ) {
          findings.push({
            tag: tagInfo.tagColon,
            tagName: lookupTagName(tagInfo.tagColon, tagInfo.group),
            vr: attr.vr,
            severity: "high",
            action: "D",
            maskedValue: maskDicomValue(rawNarrative),
            proposedReplacement: `scrub(${scrubbedRes.matchedLabels.join(",")})`,
            regulationRef: "DICOM PS3.15 SR Narrative Scrubbing / HIPAA Safe Harbor",
            isPrivate: false,
            ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
          });
        }
      }
      continue;
    }

    const rule = DICOM_RULE_BY_TAG.get(tagInfo.tagColon);
    if (rule && (profile !== "retain-device" || !DEVICE_RETAIN_TAGS.has(tagInfo.tagColon))) {
      const preview = extractValueText(attr);
      if (
        !isAlreadySafeWebValue(tagInfo.tagColon, preview, patientIdentityRemoved) &&
        !(
          profile === "retain-dates-shifted" &&
          patientIdentityRemoved &&
          SHIFT_DATE_TAGS.has(tagInfo.tagColon) &&
          attr.vr === "DA"
        )
      ) {
        findings.push({
          tag: tagInfo.tagColon,
          tagName: rule.name,
          vr: attr.vr || rule.vr,
          severity: rule.severity,
          action: rule.action,
          maskedValue: maskDicomValue(preview),
          proposedReplacement:
            rule.action === "X"
              ? "<removed>"
              : rule.action === "U"
                ? "2.25.<hmac>"
                : rule.action === "D"
                  ? "ANONYMOUS"
                  : "<zero-length>",
          regulationRef: rule.regulationRef,
          isPrivate: false,
          ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
        });
      }
    }

    if (attr.vr === "SQ" && Array.isArray(attr.Value)) {
      for (let i = 0; i < attr.Value.length; i++) {
        const item = attr.Value[i];
        if (item && typeof item === "object" && !Array.isArray(item)) {
          const nextPath = seqPrefix
            ? `${seqPrefix}.${tagInfo.tagColon}[${i}]`
            : `${tagInfo.tagColon}[${i}]`;
          scanDatasetRecursive(
            item as DicomWebDataset,
            profile,
            keepPrivate,
            patientIdentityRemoved,
            findings,
            nextPath,
          );
        }
      }
    }
  }
}

/**
 * Audits a PS3.18 DICOMweb JSON dataset or QIDO-RS dataset array against NEMA PS3.15 rules without mutating input.
 */
export function scanDicomWebJson(
  input: string | DicomWebDataset | DicomWebDataset[],
  options: { profile?: DicomProfile; keepPrivate?: boolean } = {},
): DicomWebScanResult {
  const profile = options.profile ?? "basic";
  const keepPrivate = options.keepPrivate ?? false;
  const { datasets } = normalizeWebInput(input);
  const allFindings: DicomPhiFinding[] = [];
  const dsResults: DicomWebScanResult["datasets"] = [];

  for (const [i, ds] of datasets.entries()) {
    const removed = getWebAttrText(ds, "00120062").toUpperCase() === "YES";
    const modality = getWebAttrText(ds, "00080060") || "OT";
    const findings: DicomPhiFinding[] = [];

    scanDatasetRecursive(ds, profile, keepPrivate, removed, findings);

    if (getWebAttrText(ds, "00280301").toUpperCase() === "YES") {
      findings.push({
        tag: "0028,0301",
        tagName: "BurnedInAnnotation",
        vr: "CS",
        severity: "critical",
        action: "K",
        maskedValue: "YES",
        proposedReplacement: "Pixel Masking Required",
        regulationRef: "DICOM PS3.15 Clean Pixel Option / HIPAA Safe Harbor",
        isPrivate: false,
      });
    }

    const { score, grade } = computeScanScore(findings);
    dsResults.push({
      index: i,
      modality,
      patientIdentityRemoved: removed,
      score,
      grade,
      findings,
    });
    allFindings.push(...findings);
  }

  const { score, grade } = computeScanScore(allFindings);
  return {
    datasetCount: datasets.length,
    patientIdentityRemoved: dsResults.every((d) => d.patientIdentityRemoved),
    score,
    grade,
    findings: allFindings,
    datasets: dsResults,
  };
}

interface WebDeidContext {
  profile: DicomProfile;
  secret: string;
  keepPrivate: boolean;
  referenceYear: number;
  capAgeOver89: boolean;
  shiftDays: number;
  patientIdentityRemoved: boolean;
  vault: UidVaultData;
  findings: DicomPhiFinding[];
  removedTags: number;
  modifiedTags: number;
  remappedUids: number;
}

function deidentifyDatasetRecursive(
  ds: DicomWebDataset,
  ctx: WebDeidContext,
  seqPrefix?: string,
): DicomWebDataset {
  const next: DicomWebDataset = {};

  for (const key of Object.keys(ds).sort()) {
    const attr = ds[key];
    if (!attr || typeof attr !== "object") continue;
    const tagInfo = parseHexTag8(key);
    if (!tagInfo) {
      next[key] = structuredClone(attr);
      continue;
    }

    // Preserve PixelData (including WADO-RS BulkDataURI & InlineBinary) byte/URI intact
    if (tagInfo.tagColon === "7FE0,0010") {
      next[key] = structuredClone(attr);
      continue;
    }

    if (isPrivateGroup(tagInfo.group)) {
      if (ctx.keepPrivate) {
        next[key] = structuredClone(attr);
        continue;
      }
      ctx.removedTags += 1;
      ctx.findings.push({
        tag: tagInfo.tagColon,
        tagName: lookupTagName(tagInfo.tagColon, tagInfo.group),
        vr: attr.vr,
        severity: "high",
        action: "X",
        maskedValue: maskDicomValue(extractValueText(attr)),
        proposedReplacement: "<removed>",
        regulationRef: "DICOM PS3.15 Odd-Group Private Tag Stripping",
        isPrivate: true,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      continue;
    }

    if (NARRATIVE_TEXT_TAGS.has(tagInfo.tagColon)) {
      const rawText = extractValueText(attr);
      if (rawText) {
        const res = scrubDicomNarrativeText(rawText, {
          profile: ctx.profile,
          shiftDays: ctx.shiftDays,
          capAgeOver89: ctx.capAgeOver89,
          referenceYear: ctx.referenceYear,
        });
        if (res.matchedLabels.length > 0 && res.scrubbed !== rawText) {
          ctx.modifiedTags += 1;
          ctx.findings.push({
            tag: tagInfo.tagColon,
            tagName: lookupTagName(tagInfo.tagColon, tagInfo.group),
            vr: attr.vr,
            severity: "high",
            action: "D",
            maskedValue: maskDicomValue(rawText),
            proposedReplacement: `scrub(${res.matchedLabels.join(",")})`,
            regulationRef: "DICOM PS3.15 SR Narrative Scrubbing / HIPAA Safe Harbor",
            isPrivate: false,
            ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
          });
          next[key] = { vr: attr.vr, Value: [res.scrubbed] };
          continue;
        }
      }
      next[key] = structuredClone(attr);
      continue;
    }

    const rule = DICOM_RULE_BY_TAG.get(tagInfo.tagColon);
    if (
      rule &&
      rule.action === "X" &&
      (ctx.profile !== "retain-device" || !DEVICE_RETAIN_TAGS.has(tagInfo.tagColon))
    ) {
      ctx.removedTags += 1;
      ctx.findings.push({
        tag: tagInfo.tagColon,
        tagName: rule.name,
        vr: attr.vr || rule.vr,
        severity: rule.severity,
        action: "X",
        maskedValue: maskDicomValue(extractValueText(attr)),
        proposedReplacement: "<removed>",
        regulationRef: rule.regulationRef,
        isPrivate: false,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      continue;
    }

    if (attr.vr === "SQ" && Array.isArray(attr.Value)) {
      const mappedItems = attr.Value.map((item, idx) => {
        if (item && typeof item === "object" && !Array.isArray(item)) {
          const nextPath = seqPrefix
            ? `${seqPrefix}.${tagInfo.tagColon}[${idx}]`
            : `${tagInfo.tagColon}[${idx}]`;
          return deidentifyDatasetRecursive(item as DicomWebDataset, ctx, nextPath);
        }
        return item;
      });
      next[key] = { vr: "SQ", Value: mappedItems };
      continue;
    }

    if (!rule || (ctx.profile === "retain-device" && DEVICE_RETAIN_TAGS.has(tagInfo.tagColon))) {
      next[key] = structuredClone(attr);
      continue;
    }

    const rawText = extractValueText(attr);
    if (isAlreadySafeWebValue(tagInfo.tagColon, rawText, ctx.patientIdentityRemoved)) {
      next[key] = structuredClone(attr);
      continue;
    }

    if (
      ctx.profile === "retain-dates-shifted" &&
      SHIFT_DATE_TAGS.has(tagInfo.tagColon) &&
      attr.vr === "DA"
    ) {
      const shiftedValues = (attr.Value ?? []).map((v) =>
        typeof v === "string"
          ? shiftDicomDate(
              v,
              ctx.shiftDays,
              tagInfo.tagColon === "0010,0030",
              ctx.referenceYear,
              ctx.capAgeOver89,
            )
          : v,
      );
      ctx.modifiedTags += 1;
      ctx.findings.push({
        tag: tagInfo.tagColon,
        tagName: rule.name,
        vr: attr.vr,
        severity: rule.severity,
        action: "Z",
        maskedValue: maskDicomValue(rawText),
        proposedReplacement: shiftedValues.map(String).join("\\"),
        regulationRef: rule.regulationRef,
        isPrivate: false,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      next[key] = { vr: attr.vr, Value: shiftedValues };
      continue;
    }

    if (rule.action === "U") {
      const remappedValues = (attr.Value ?? []).map((v) => {
        if (typeof v !== "string" || !v.trim()) return v;
        const originalUid = v.trim();
        const mappedUid = ctx.vault.uidMap[originalUid] ?? deriveDicomUid(originalUid, ctx.secret);
        ctx.vault.uidMap[originalUid] = mappedUid;
        ctx.remappedUids += 1;
        return mappedUid;
      });
      ctx.modifiedTags += 1;
      ctx.findings.push({
        tag: tagInfo.tagColon,
        tagName: rule.name,
        vr: "UI",
        severity: rule.severity,
        action: "U",
        maskedValue: maskDicomValue(rawText),
        proposedReplacement: remappedValues.map(String).join("\\"),
        regulationRef: rule.regulationRef,
        isPrivate: false,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      next[key] = {
        vr: attr.vr || "UI",
        ...(remappedValues.length > 0 ? { Value: remappedValues } : {}),
      };
      continue;
    }

    const dummy = rule.action === "D" ? "ANONYMOUS" : "";
    ctx.modifiedTags += 1;
    ctx.findings.push({
      tag: tagInfo.tagColon,
      tagName: rule.name,
      vr: attr.vr || rule.vr,
      severity: rule.severity,
      action: rule.action,
      maskedValue: maskDicomValue(rawText),
      proposedReplacement: dummy || "<zero-length>",
      regulationRef: rule.regulationRef,
      isPrivate: false,
      ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
    });

    if (!dummy) {
      next[key] = { vr: attr.vr || rule.vr };
    } else if ((attr.vr || rule.vr) === "PN") {
      next[key] = { vr: "PN", Value: [{ Alphabetic: dummy }] };
    } else {
      next[key] = { vr: attr.vr || rule.vr, Value: [dummy] };
    }
  }

  return next;
}

/**
 * De-identifies a PS3.18 DICOMweb JSON dataset or QIDO-RS array per NEMA PS3.15
 * while preserving PixelData `BulkDataURI` / `InlineBinary` and maintaining a shared HMAC-signed UidVault.
 */
export function deidentifyDicomWebJson(
  input: string | DicomWebDataset | DicomWebDataset[],
  options: DicomDeidentifyOptions = {},
): DicomWebDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const keepPrivate = options.keepPrivate ?? false;
  const referenceYear = options.referenceYear ?? 2026;
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const { isArray, datasets } = normalizeWebInput(input);

  const beforeScan = scanDicomWebJson(datasets, {
    profile,
    keepPrivate,
  });
  const vault = createEmptyVault(profile, options.vault);
  const allFindings: DicomPhiFinding[] = [];
  let removedTags = 0;
  let modifiedTags = 0;
  let remappedUids = 0;

  const anonymizedDatasets = datasets.map((ds) => {
    const studyUid = getWebAttrText(ds, "0020000D") || "default-study";
    const shiftDays = options.shiftDays ?? deriveDicomShiftDays(secret, studyUid);
    if (profile === "retain-dates-shifted") {
      vault.dateShifts[studyUid] = shiftDays;
    }

    const ctx: WebDeidContext = {
      profile,
      secret,
      keepPrivate,
      referenceYear,
      capAgeOver89,
      shiftDays,
      patientIdentityRemoved: getWebAttrText(ds, "00120062").toUpperCase() === "YES",
      vault,
      findings: [],
      removedTags: 0,
      modifiedTags: 0,
      remappedUids: 0,
    };

    const scrubbed = deidentifyDatasetRecursive(ds, ctx);
    scrubbed["00120062"] = { vr: "CS", Value: ["YES"] };
    scrubbed["00120063"] = {
      vr: "LO",
      Value: [`dicomguard PS3.15 ${profile}${keepPrivate ? " keep-private" : ""} dicomweb`],
    };

    allFindings.push(...ctx.findings);
    removedTags += ctx.removedTags;
    modifiedTags += ctx.modifiedTags;
    remappedUids += ctx.remappedUids;
    return scrubbed;
  });

  const data: DicomWebDataset | DicomWebDataset[] = isArray
    ? anonymizedDatasets
    : (anonymizedDatasets[0] ?? {});
  const afterScan = scanDicomWebJson(data, { profile, keepPrivate });
  const signedVault = signUidVault(vault, secret);

  return {
    output: JSON.stringify(data, null, 2),
    data,
    datasetCount: anonymizedDatasets.length,
    scoreBefore: beforeScan.score,
    scoreAfter: afterScan.score,
    removedTags,
    modifiedTags,
    remappedUids,
    findings: allFindings,
    vault: signedVault,
  };
}
