import { assessBurnedInRisk } from "./burned-in.js";
import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  sha256HexBytes,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import {
  decodeDicomText,
  encodeDicomText,
  formatElementPreview,
  parseDicomPart10,
  parseSequenceItems,
  serializeSequenceItems,
  writeDicomPart10,
} from "./dicom-binary.js";
import { DICOM_RULE_BY_TAG, formatTagHex, isPrivateGroup, lookupTagName } from "./dictionary.js";
import { scrubDicomNarrativeText } from "./sr-text.js";
import {
  type DicomDeidentifyOptions,
  type DicomDeidentifyResult,
  type DicomElement,
  type DicomFileScanResult,
  type DicomInspectResult,
  type DicomPhiFinding,
  type DicomProfile,
  type DicomSeriesDeidentifyResult,
  type DicomSeriesSliceInput,
  type DicomSeriesSliceResult,
  type MultiDicomScanReport,
  type ParsedDicom,
  type Severity,
  TRANSFER_SYNTAX,
  type UidVaultData,
} from "./types.js";

export const DEVICE_RETAIN_TAGS = new Set(["0008,1010", "0018,1000", "0018,1030"]);
export const NARRATIVE_TEXT_TAGS = new Set(["0040,A160", "0010,4000", "0032,4000"]);
export const SHIFT_DATE_TAGS = new Set([
  "0008,0020",
  "0008,0021",
  "0008,0022",
  "0008,0023",
  "0008,0024",
  "0010,0030",
  "0040,0244",
  "0040,A121",
]);

export function maskDicomValue(raw: string): string {
  const val = raw.trim();
  if (!val) return "(empty)";
  if (val.length <= 4) return "****";
  if (val.length <= 8) return `${val.slice(0, 1)}***${val.slice(-1)}`;
  return `${val.slice(0, 3)}***${val.slice(-3)}`;
}

function getTagValueText(parsed: ParsedDicom, tag: string): string {
  const el = parsed.elements.find((item) => item.tag === tag);
  return el ? decodeDicomText(el.rawValue, el.vr).trim() : "";
}

function getPixelStats(parsed: ParsedDicom): { bytes: number; sha256: string } {
  const pixelEl = parsed.elements.find((el) => el.tag === "7FE0,0010");
  if (!pixelEl) {
    return { bytes: 0, sha256: sha256HexBytes(new Uint8Array(0)) };
  }
  return {
    bytes: pixelEl.rawValue.length,
    sha256: sha256HexBytes(pixelEl.rawValue),
  };
}

function computeGrade(score: number): DicomFileScanResult["grade"] {
  if (score === 100) return "A+";
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function computeScanScore(findings: ReadonlyArray<{ severity: Severity }>): {
  score: number;
  grade: DicomFileScanResult["grade"];
} {
  let penalty = 0;
  for (const f of findings) {
    penalty +=
      f.severity === "critical" ? 18 : f.severity === "high" ? 10 : f.severity === "medium" ? 5 : 2;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  return { score, grade: computeGrade(score) };
}

function isAlreadyAnonymizedValue(
  el: DicomElement,
  val: string,
  patientIdentityRemoved: boolean,
): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (trimmed === "ANONYMOUS" || trimmed === "REDACTED" || trimmed === "[ANONYMIZED]") {
    return true;
  }
  if (el.vr === "UI" && patientIdentityRemoved && trimmed.startsWith("2.25.")) {
    return true;
  }
  return false;
}

/**
 * Inspects binary DICOM Part 10 metadata, private tags, burned-in risk, and PixelData SHA-256.
 */
export function inspectDicom(input: Uint8Array): DicomInspectResult {
  const parsed = parseDicomPart10(input);
  const pix = getPixelStats(parsed);
  const burnedInRisk = assessBurnedInRisk(parsed);
  const removedFlag = getTagValueText(parsed, "0012,0062").toUpperCase() === "YES";
  const privateTagCount = parsed.elements.filter((el) => isPrivateGroup(el.group)).length;

  return {
    transferSyntaxUid: parsed.transferSyntaxUid,
    fileSize: parsed.byteLength,
    elementCount: parsed.elements.length,
    privateTagCount,
    pixelDataBytes: pix.bytes,
    pixelDataSha256: pix.sha256,
    patientIdentityRemoved: removedFlag,
    burnedInRisk,
    elements: parsed.elements.map((el) => ({
      tag: el.tag,
      vr: el.vr,
      name: lookupTagName(el.tag, el.group),
      length: el.rawValue.length,
      isPrivate: Boolean(el.isPrivate || isPrivateGroup(el.group)),
      isPixelData: el.tag === "7FE0,0010",
      preview: formatElementPreview(el),
    })),
  };
}

function scanElementsRecursive(
  elements: DicomElement[],
  profile: DicomProfile,
  keepPrivate: boolean,
  patientIdentityRemoved: boolean,
  implicitVr: boolean,
  littleEndian: boolean,
  findings: DicomPhiFinding[],
  seqPrefix?: string,
): void {
  for (const el of elements) {
    if (isPrivateGroup(el.group)) {
      if (keepPrivate) continue;
      const preview = formatElementPreview(el);
      findings.push({
        tag: el.tag,
        tagName: lookupTagName(el.tag, el.group),
        vr: el.vr,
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

    if (NARRATIVE_TEXT_TAGS.has(el.tag)) {
      const rawNarrative = decodeDicomText(el.rawValue, el.vr).trim();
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
          tag: el.tag,
          tagName: lookupTagName(el.tag, el.group),
          vr: el.vr,
          severity: "high",
          action: "D",
          maskedValue: maskDicomValue(rawNarrative),
          proposedReplacement: `scrub(${scrubbedRes.matchedLabels.join(",")})`,
          regulationRef: "DICOM PS3.15 SR Narrative Scrubbing / HIPAA Safe Harbor",
          isPrivate: false,
          ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
        });
      }
      continue;
    }

    const rule = DICOM_RULE_BY_TAG.get(el.tag);
    if (rule && (profile !== "retain-device" || !DEVICE_RETAIN_TAGS.has(el.tag))) {
      const preview = formatElementPreview(el);
      if (
        !isAlreadyAnonymizedValue(el, preview, patientIdentityRemoved) &&
        !(
          profile === "retain-dates-shifted" &&
          patientIdentityRemoved &&
          SHIFT_DATE_TAGS.has(el.tag)
        )
      ) {
        const replacement =
          rule.action === "U"
            ? "2.25.<hmac-uid>"
            : rule.action === "D"
              ? "ANONYMOUS"
              : rule.action === "Z"
                ? "<zero-length>"
                : "<removed>";

        findings.push({
          tag: el.tag,
          tagName: rule.name,
          vr: el.vr,
          severity: rule.severity,
          action: rule.action,
          maskedValue: maskDicomValue(preview),
          proposedReplacement: replacement,
          regulationRef: rule.regulationRef,
          isPrivate: false,
          ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
        });
      }
      if (el.vr !== "SQ") {
        continue;
      }
    }

    if (el.vr === "SQ") {
      const items = parseSequenceItems(el.rawValue, implicitVr, littleEndian);
      if (items) {
        for (let i = 0; i < items.length; i++) {
          const nestedPath = seqPrefix ? `${seqPrefix}.${el.tag}[${i}]` : `${el.tag}[${i}]`;
          scanElementsRecursive(
            items[i] ?? [],
            profile,
            keepPrivate,
            patientIdentityRemoved,
            implicitVr,
            littleEndian,
            findings,
            nestedPath,
          );
        }
      }
    }
  }
}

/**
 * Audits a binary DICOM file against NEMA PS3.15 confidentiality rules without mutating bytes.
 */
export function scanDicom(
  input: Uint8Array,
  options: { file?: string; profile?: DicomProfile; keepPrivate?: boolean } = {},
): DicomFileScanResult {
  const parsed = parseDicomPart10(input);
  const profile = options.profile ?? "basic";
  const keepPrivate = options.keepPrivate ?? false;
  const patientIdentityRemoved = getTagValueText(parsed, "0012,0062").toUpperCase() === "YES";
  const burnedInRisk = assessBurnedInRisk(parsed);
  const pix = getPixelStats(parsed);
  const findings: DicomPhiFinding[] = [];
  const implicitVr = parsed.transferSyntaxUid === TRANSFER_SYNTAX.IMPLICIT_VR_LE;
  const littleEndian = parsed.transferSyntaxUid !== TRANSFER_SYNTAX.EXPLICIT_VR_BE;

  scanElementsRecursive(
    parsed.elements,
    profile,
    keepPrivate,
    patientIdentityRemoved,
    implicitVr,
    littleEndian,
    findings,
  );

  // Flag explicit burned-in pixel confirmation as a finding
  if (burnedInRisk.burnedInAnnotation === "YES") {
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
  return {
    file: options.file ?? "input.dcm",
    modality: burnedInRisk.modality,
    patientIdentityRemoved,
    score,
    grade,
    findings,
    burnedInRisk,
    pixelDataSha256: pix.sha256,
  };
}

function makeMarkerElement(
  group: number,
  element: number,
  vr: string,
  value: string,
): DicomElement {
  return {
    group,
    element,
    tag: formatTagHex(group, element),
    vr,
    explicitVr: true,
    rawValue: encodeDicomText(value, vr),
    isPrivate: false,
  };
}

interface DeidentifyPassContext {
  profile: DicomProfile;
  secret: string;
  keepPrivate: boolean;
  referenceYear: number;
  capAgeOver89: boolean;
  shiftDays: number;
  patientIdentityRemoved: boolean;
  implicitVr: boolean;
  littleEndian: boolean;
  vault: UidVaultData;
  findings: DicomPhiFinding[];
  removedTags: number;
  modifiedTags: number;
  remappedUids: number;
  sopDerivedUid?: string;
}

function deidentifyElementsRecursive(
  elements: DicomElement[],
  ctx: DeidentifyPassContext,
  seqPrefix?: string,
): { nextElements: DicomElement[]; changedHere: boolean } {
  const nextElements: DicomElement[] = [];
  let changedHere = false;

  for (const el of elements) {
    if (isPrivateGroup(el.group) && !ctx.keepPrivate) {
      ctx.removedTags += 1;
      changedHere = true;
      ctx.findings.push({
        tag: el.tag,
        tagName: lookupTagName(el.tag, el.group),
        vr: el.vr,
        severity: "high",
        action: "X",
        maskedValue: maskDicomValue(formatElementPreview(el)),
        proposedReplacement: "<removed>",
        regulationRef: "DICOM PS3.15 Private Attribute Removal",
        isPrivate: true,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      continue;
    }

    if (NARRATIVE_TEXT_TAGS.has(el.tag)) {
      const rawNarrative = decodeDicomText(el.rawValue, el.vr);
      const scrubbedRes = scrubDicomNarrativeText(rawNarrative, {
        profile: ctx.profile,
        shiftDays: ctx.shiftDays,
        capAgeOver89: ctx.capAgeOver89,
        referenceYear: ctx.referenceYear,
      });
      if (scrubbedRes.matchedLabels.length > 0 && scrubbedRes.scrubbed !== rawNarrative) {
        ctx.modifiedTags += 1;
        changedHere = true;
        ctx.findings.push({
          tag: el.tag,
          tagName: lookupTagName(el.tag, el.group),
          vr: el.vr,
          severity: "high",
          action: "D",
          maskedValue: maskDicomValue(rawNarrative),
          proposedReplacement: `scrub(${scrubbedRes.matchedLabels.join(",")})`,
          regulationRef: "DICOM PS3.15 SR Narrative Scrubbing / HIPAA Safe Harbor",
          isPrivate: false,
          ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
        });
        nextElements.push({
          ...el,
          rawValue: encodeDicomText(scrubbedRes.scrubbed, el.vr),
        });
      } else {
        nextElements.push(el);
      }
      continue;
    }

    const rule = DICOM_RULE_BY_TAG.get(el.tag);
    if (
      rule?.action === "X" &&
      (ctx.profile !== "retain-device" || !DEVICE_RETAIN_TAGS.has(el.tag))
    ) {
      ctx.removedTags += 1;
      changedHere = true;
      ctx.findings.push({
        tag: el.tag,
        tagName: rule.name,
        vr: el.vr,
        severity: rule.severity,
        action: "X",
        maskedValue: maskDicomValue(formatElementPreview(el)),
        proposedReplacement: "<removed>",
        regulationRef: rule.regulationRef,
        isPrivate: false,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      continue;
    }

    if (el.vr === "SQ") {
      const items = parseSequenceItems(el.rawValue, ctx.implicitVr, ctx.littleEndian);
      if (items) {
        const nextItems: DicomElement[][] = [];
        let sqChanged = false;
        for (let i = 0; i < items.length; i++) {
          const nestedPath = seqPrefix ? `${seqPrefix}.${el.tag}[${i}]` : `${el.tag}[${i}]`;
          const nestedRes = deidentifyElementsRecursive(items[i] ?? [], ctx, nestedPath);
          if (nestedRes.changedHere) sqChanged = true;
          nextItems.push(nestedRes.nextElements);
        }
        if (sqChanged) {
          changedHere = true;
          nextElements.push({
            ...el,
            rawValue: serializeSequenceItems(nextItems, ctx.implicitVr, ctx.littleEndian),
            undefinedLength: false,
          });
        } else {
          nextElements.push(el);
        }
        continue;
      }
    }

    if (!rule || (ctx.profile === "retain-device" && DEVICE_RETAIN_TAGS.has(el.tag))) {
      nextElements.push(el);
      continue;
    }

    const rawText = formatElementPreview(el);
    if (isAlreadyAnonymizedValue(el, rawText, ctx.patientIdentityRemoved)) {
      if (!seqPrefix && el.tag === "0008,0018" && el.vr === "UI") {
        ctx.sopDerivedUid = decodeDicomText(el.rawValue, "UI").trim();
      }
      nextElements.push(el);
      continue;
    }

    if (ctx.profile === "retain-dates-shifted" && SHIFT_DATE_TAGS.has(el.tag) && el.vr === "DA") {
      const shifted = shiftDicomDate(
        decodeDicomText(el.rawValue, "DA"),
        ctx.shiftDays,
        el.tag === "0010,0030",
        ctx.referenceYear,
        ctx.capAgeOver89,
      );
      ctx.findings.push({
        tag: el.tag,
        tagName: rule.name,
        vr: el.vr,
        severity: rule.severity,
        action: "Z",
        maskedValue: maskDicomValue(rawText),
        proposedReplacement: shifted,
        regulationRef: rule.regulationRef,
        isPrivate: false,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      nextElements.push({
        ...el,
        rawValue: encodeDicomText(shifted, el.vr),
      });
      ctx.modifiedTags += 1;
      changedHere = true;
      continue;
    }

    if (rule.action === "U") {
      const originalUid = decodeDicomText(el.rawValue, "UI").trim();
      const mappedUid = ctx.vault.uidMap[originalUid] ?? deriveDicomUid(originalUid, ctx.secret);
      ctx.vault.uidMap[originalUid] = mappedUid;
      if (!seqPrefix && el.tag === "0008,0018") {
        ctx.sopDerivedUid = mappedUid;
      }
      ctx.remappedUids += 1;
      ctx.modifiedTags += 1;
      changedHere = true;
      ctx.findings.push({
        tag: el.tag,
        tagName: rule.name,
        vr: el.vr,
        severity: rule.severity,
        action: "U",
        maskedValue: maskDicomValue(originalUid),
        proposedReplacement: mappedUid,
        regulationRef: rule.regulationRef,
        isPrivate: false,
        ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
      });
      nextElements.push({
        ...el,
        rawValue: encodeDicomText(mappedUid, "UI"),
      });
      continue;
    }

    const dummy = rule.action === "D" ? "ANONYMOUS" : "";
    ctx.modifiedTags += 1;
    changedHere = true;
    ctx.findings.push({
      tag: el.tag,
      tagName: rule.name,
      vr: el.vr,
      severity: rule.severity,
      action: rule.action,
      maskedValue: maskDicomValue(rawText),
      proposedReplacement: dummy || "<zero-length>",
      regulationRef: rule.regulationRef,
      isPrivate: false,
      ...(seqPrefix ? { sequencePath: seqPrefix } : {}),
    });
    nextElements.push({
      ...el,
      rawValue: encodeDicomText(dummy, el.vr),
    });
  }

  return { nextElements, changedHere };
}

/**
 * De-identifies a binary DICOM Part 10 file per NEMA PS3.15 while keeping PixelData byte-for-byte intact.
 */
export function deidentifyDicom(
  input: Uint8Array,
  options: DicomDeidentifyOptions = {},
): DicomDeidentifyResult {
  const parsed = parseDicomPart10(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  const keepPrivate = options.keepPrivate ?? false;
  const referenceYear = options.referenceYear ?? 2026;
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const burnedInRisk = assessBurnedInRisk(parsed);
  const beforePix = getPixelStats(parsed);
  const patientIdentityRemoved = getTagValueText(parsed, "0012,0062").toUpperCase() === "YES";

  const studyUid = getTagValueText(parsed, "0020,000D") || "default-study";
  const shiftDays = options.shiftDays ?? deriveDicomShiftDays(secret, studyUid);
  const vault = createEmptyVault(profile, options.vault);
  if (profile === "retain-dates-shifted") {
    vault.dateShifts[studyUid] = shiftDays;
  }

  const ctx: DeidentifyPassContext = {
    profile,
    secret,
    keepPrivate,
    referenceYear,
    capAgeOver89,
    shiftDays,
    patientIdentityRemoved,
    implicitVr: parsed.transferSyntaxUid === TRANSFER_SYNTAX.IMPLICIT_VR_LE,
    littleEndian: parsed.transferSyntaxUid !== TRANSFER_SYNTAX.EXPLICIT_VR_BE,
    vault,
    findings: [],
    removedTags: 0,
    modifiedTags: 0,
    remappedUids: 0,
  };

  const { nextElements } = deidentifyElementsRecursive(parsed.elements, ctx);
  const { findings, removedTags, modifiedTags, remappedUids, sopDerivedUid } = ctx;

  // Synchronize Group 0002 MediaStorageSOPInstanceUID with SOPInstanceUID (0008,0018)
  if (sopDerivedUid) {
    const idx0002 = nextElements.findIndex((el) => el.tag === "0002,0003");
    const syncedEl = makeMarkerElement(0x0002, 0x0003, "UI", sopDerivedUid);
    if (idx0002 >= 0) {
      nextElements[idx0002] = syncedEl;
    } else {
      nextElements.push(syncedEl);
    }
  }

  // Stamp NEMA PS3.15 De-identification markers (0012,0062 & 0012,0063)
  const filtered = nextElements.filter((el) => el.tag !== "0012,0062" && el.tag !== "0012,0063");
  filtered.push(makeMarkerElement(0x0012, 0x0062, "CS", "YES"));
  filtered.push(makeMarkerElement(0x0012, 0x0063, "LO", `DICOM PS3.15 ${profile} (dicomguard)`));

  const outBytes = writeDicomPart10({
    preamble: parsed.preamble,
    transferSyntaxUid: parsed.transferSyntaxUid,
    elements: filtered,
    byteLength: 0,
  });

  const reparsed = parseDicomPart10(outBytes);
  const afterPix = getPixelStats(reparsed);
  const signedVault = signUidVault(
    {
      version: vault.version,
      profile: vault.profile,
      createdAt: vault.createdAt,
      uidMap: vault.uidMap,
      dateShifts: vault.dateShifts,
    },
    secret,
  );

  return {
    profile,
    bytes: outBytes,
    changed: removedTags > 0 || modifiedTags > 0,
    removedTags,
    modifiedTags,
    remappedUids,
    pixelDataBytesBefore: beforePix.bytes,
    pixelDataBytesAfter: afterPix.bytes,
    pixelDataSha256Before: beforePix.sha256,
    pixelDataSha256After: afterPix.sha256,
    pixelDataIntact: beforePix.bytes === afterPix.bytes && beforePix.sha256 === afterPix.sha256,
    burnedInRisk,
    findings,
    vault: signedVault,
  };
}

/**
 * De-identifies an ordered multi-slice DICOM study/series while preserving shared StudyInstanceUID &
 * SeriesInstanceUID across slices via a single HMAC-signed UidVault.
 */
export function deidentifyDicomSeries(
  slices: DicomSeriesSliceInput[],
  options: DicomDeidentifyOptions = {},
): DicomSeriesDeidentifyResult {
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-local-key";
  let runningVault: UidVaultData = createEmptyVault(profile, options.vault);

  const results: DicomSeriesSliceResult[] = [];
  let allPixelDataIntact = true;
  let totalRemovedTags = 0;
  let totalModifiedTags = 0;
  let totalRemappedUids = 0;

  for (const slice of slices) {
    const res = deidentifyDicom(slice.bytes, { ...options, profile, secret, vault: runningVault });
    runningVault = res.vault;
    allPixelDataIntact = allPixelDataIntact && res.pixelDataIntact;
    totalRemovedTags += res.removedTags;
    totalModifiedTags += res.modifiedTags;
    totalRemappedUids += res.remappedUids;
    results.push({ name: slice.name, ...res });
  }

  const finalVault = signUidVault(
    {
      version: runningVault.version,
      profile: runningVault.profile,
      createdAt: runningVault.createdAt,
      uidMap: runningVault.uidMap,
      dateShifts: runningVault.dateShifts,
    },
    secret,
  );

  return {
    profile,
    sliceCount: results.length,
    allPixelDataIntact,
    totalRemovedTags,
    totalModifiedTags,
    totalRemappedUids,
    slices: results,
    vault: finalVault,
  };
}

export function buildMultiDicomReport(
  appVersion: string,
  files: DicomFileScanResult[],
  profile: DicomProfile = "basic",
): MultiDicomScanReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let totalFindings = 0;

  for (const file of files) {
    totalFindings += file.findings.length;
    for (const f of file.findings) {
      bySeverity[f.severity] += 1;
    }
  }

  const avgScore =
    files.length === 0
      ? 100
      : Math.round(files.reduce((sum, f) => sum + f.score, 0) / files.length);

  return {
    version: appVersion,
    scannedAt: new Date().toISOString(),
    profile,
    filesScanned: files.length,
    totalFindings,
    score: avgScore,
    grade: computeGrade(avgScore),
    bySeverity,
    files,
  };
}
