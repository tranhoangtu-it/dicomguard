import { deidentifyDicom, scanDicom } from "./deidentify.js";
import {
  decodeDicomText,
  encodeDicomText,
  parseDicomPart10,
  parseSequenceItems,
  serializeSequenceItems,
  writeDicomPart10,
} from "./dicom-binary.js";
import {
  type DicomDeidentifyOptions,
  type DicomElement,
  type DicomFileScanResult,
  type DicomProfile,
  TRANSFER_SYNTAX,
} from "./types.js";

export const DICOMDIR_MEDIA_STORAGE_SOP_CLASS_UID = "1.2.840.10008.1.3.10";

export interface DicomDirInspectResult {
  isDicomDir: boolean;
  mediaStorageSopClassUid: string;
  fileSetId: string;
  recordCount: number;
  patientCount: number;
  studyCount: number;
  seriesCount: number;
  imageCount: number;
  otherRecordCount: number;
  referencedFileIds: string[];
  patientNames: string[];
  patientIds: string[];
  studyDates: string[];
  institutions: string[];
}

export interface DicomDirScanResult extends DicomFileScanResult {
  header: DicomDirInspectResult;
}

export interface DicomDirDeidentifyResult {
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findingsCount: number;
  modifiedTags: number;
  removedTags: number;
  headerBefore: DicomDirInspectResult;
  headerAfter: DicomDirInspectResult;
  directoryStructurePreserved: boolean;
  referencedFileIdsPreserved: boolean;
}

function makeTextEl(group: number, element: number, vr: string, val: string): DicomElement {
  const tag = `${group.toString(16).toUpperCase().padStart(4, "0")},${element
    .toString(16)
    .toUpperCase()
    .padStart(4, "0")}`;
  return {
    group,
    element,
    tag,
    vr,
    explicitVr: true,
    rawValue: encodeDicomText(val, vr),
  };
}

function makeUlEl(group: number, element: number, val: number): DicomElement {
  const tag = `${group.toString(16).toUpperCase().padStart(4, "0")},${element
    .toString(16)
    .toUpperCase()
    .padStart(4, "0")}`;
  const raw = new Uint8Array(4);
  new DataView(raw.buffer).setUint32(0, val >>> 0, true);
  return {
    group,
    element,
    tag,
    vr: "UL",
    explicitVr: true,
    rawValue: raw,
  };
}

function makeUsEl(group: number, element: number, val: number): DicomElement {
  const tag = `${group.toString(16).toUpperCase().padStart(4, "0")},${element
    .toString(16)
    .toUpperCase()
    .padStart(4, "0")}`;
  const raw = new Uint8Array(2);
  new DataView(raw.buffer).setUint16(0, val & 0xffff, true);
  return {
    group,
    element,
    tag,
    vr: "US",
    explicitVr: true,
    rawValue: raw,
  };
}

function findTagText(elements: ReadonlyArray<DicomElement>, tag: string): string {
  const found = elements.find((e) => e.tag === tag);
  return found ? decodeDicomText(found.rawValue, found.vr).trim() : "";
}

/**
 * Checks whether a binary buffer is a DICOM Part 10 Media Storage Directory (`DICOMDIR`,
 * SOP Class UID `1.2.840.10008.1.3.10` or root `0004,1220` DirectoryRecordSequence).
 */
export function isDicomDirBytes(bytes: Uint8Array): boolean {
  if (bytes.length < 132) return false;
  if (bytes[128] !== 0x44 || bytes[129] !== 0x49 || bytes[130] !== 0x43 || bytes[131] !== 0x4d) {
    return false;
  }
  try {
    const parsed = parseDicomPart10(bytes);
    const mediaSop = findTagText(parsed.elements, "0002,0002");
    if (mediaSop === DICOMDIR_MEDIA_STORAGE_SOP_CLASS_UID) {
      return true;
    }
    return parsed.elements.some((el) => el.tag === "0004,1220");
  } catch {
    return false;
  }
}

/**
 * Inspects a binary `DICOMDIR` Media Storage Directory, summarizing hierarchy counts,
 * referenced slice paths `(0004,1500)`, and PHI metadata inside directory records.
 */
export function inspectDicomDir(bytes: Uint8Array): DicomDirInspectResult {
  const parsed = parseDicomPart10(bytes);
  const mediaStorageSopClassUid = findTagText(parsed.elements, "0002,0002");
  const fileSetId = findTagText(parsed.elements, "0004,1130");
  const seqEl = parsed.elements.find((el) => el.tag === "0004,1220" && el.vr === "SQ");
  const implicitVr = parsed.transferSyntaxUid === TRANSFER_SYNTAX.IMPLICIT_VR_LE;
  const littleEndian = parsed.transferSyntaxUid !== TRANSFER_SYNTAX.EXPLICIT_VR_BE;
  const items = seqEl ? (parseSequenceItems(seqEl.rawValue, implicitVr, littleEndian) ?? []) : [];

  let patientCount = 0;
  let studyCount = 0;
  let seriesCount = 0;
  let imageCount = 0;
  let otherRecordCount = 0;
  const referencedFileIds: string[] = [];
  const patientNames: string[] = [];
  const patientIds: string[] = [];
  const studyDates: string[] = [];
  const institutions: string[] = [];

  for (const item of items) {
    const recType = findTagText(item, "0004,1430").toUpperCase();
    if (recType === "PATIENT") patientCount += 1;
    else if (recType === "STUDY") studyCount += 1;
    else if (recType === "SERIES") seriesCount += 1;
    else if (recType === "IMAGE") imageCount += 1;
    else otherRecordCount += 1;

    const refId = findTagText(item, "0004,1500");
    if (refId) referencedFileIds.push(refId);

    const pname = findTagText(item, "0010,0010");
    if (pname) patientNames.push(pname);

    const pid = findTagText(item, "0010,0020");
    if (pid) patientIds.push(pid);

    const sdate = findTagText(item, "0008,0020");
    if (sdate) studyDates.push(sdate);

    const inst = findTagText(item, "0008,0080");
    if (inst) institutions.push(inst);
  }

  return {
    isDicomDir: mediaStorageSopClassUid === DICOMDIR_MEDIA_STORAGE_SOP_CLASS_UID || Boolean(seqEl),
    mediaStorageSopClassUid,
    fileSetId,
    recordCount: items.length,
    patientCount,
    studyCount,
    seriesCount,
    imageCount,
    otherRecordCount,
    referencedFileIds,
    patientNames,
    patientIds,
    studyDates,
    institutions,
  };
}

/**
 * Audits a binary `DICOMDIR` for unredacted NEMA PS3.15 PHI inside `(0004,1220)` Directory Records.
 */
export function scanDicomDir(
  bytes: Uint8Array,
  options: { file?: string; profile?: DicomProfile; keepPrivate?: boolean } = {},
): DicomDirScanResult {
  const header = inspectDicomDir(bytes);
  const scanRes = scanDicom(bytes, {
    file: options.file ?? "DICOMDIR",
    profile: options.profile ?? "basic",
    keepPrivate: options.keepPrivate ?? false,
  });
  return {
    ...scanRes,
    header,
  };
}

/**
 * De-identifies a binary `DICOMDIR` directory file while keeping `(0004,1430)` hierarchy counts and
 * `(0004,1500)` ReferencedFileID media paths strictly intact.
 */
export function deidentifyDicomDir(
  bytes: Uint8Array,
  options: DicomDeidentifyOptions = {},
): DicomDirDeidentifyResult {
  const headerBefore = inspectDicomDir(bytes);
  const scanBefore = scanDicom(bytes, {
    profile: options.profile ?? "basic",
    keepPrivate: options.keepPrivate ?? false,
  });
  const res = deidentifyDicom(bytes, options);
  const scanAfter = scanDicom(res.bytes, {
    profile: options.profile ?? "basic",
    keepPrivate: options.keepPrivate ?? false,
  });
  const headerAfter = inspectDicomDir(res.bytes);

  const directoryStructurePreserved =
    headerBefore.recordCount === headerAfter.recordCount &&
    headerBefore.patientCount === headerAfter.patientCount &&
    headerBefore.studyCount === headerAfter.studyCount &&
    headerBefore.seriesCount === headerAfter.seriesCount &&
    headerBefore.imageCount === headerAfter.imageCount;

  const referencedFileIdsPreserved =
    headerBefore.referencedFileIds.length === headerAfter.referencedFileIds.length &&
    headerBefore.referencedFileIds.every((id, idx) => id === headerAfter.referencedFileIds[idx]);

  return {
    outputBytes: res.bytes,
    fileSize: res.bytes.length,
    scoreBefore: scanBefore.score,
    scoreAfter: scanAfter.score,
    gradeAfter: scanAfter.grade,
    findingsCount: res.findings.length,
    modifiedTags: res.modifiedTags,
    removedTags: res.removedTags,
    headerBefore,
    headerAfter,
    directoryStructurePreserved,
    referencedFileIdsPreserved,
  };
}

/**
 * Builds a synthetic DICOM Part 10 `DICOMDIR` (`1.2.840.10008.1.3.10`) binary containing nested
 * `PATIENT -> STUDY -> SERIES -> IMAGE` directory records with realistic PHI and `(0004,1500)` paths.
 */
export function buildSampleDicomDirBytes(): Uint8Array {
  const patientItem: DicomElement[] = [
    makeUlEl(0x0004, 0x1400, 0),
    makeUsEl(0x0004, 0x1410, 0xffff),
    makeTextEl(0x0004, 0x1430, "CS", "PATIENT"),
    makeUlEl(0x0004, 0x1420, 0),
    makeTextEl(0x0010, 0x0010, "PN", "Tran^Minh^Anh"),
    makeTextEl(0x0010, 0x0020, "LO", "MRN-DICOMDIR-8801"),
    makeTextEl(0x0010, 0x0030, "DA", "19820714"),
  ];

  const studyItem: DicomElement[] = [
    makeUlEl(0x0004, 0x1400, 0),
    makeUsEl(0x0004, 0x1410, 0xffff),
    makeTextEl(0x0004, 0x1430, "CS", "STUDY"),
    makeUlEl(0x0004, 0x1420, 0),
    makeTextEl(0x0008, 0x0020, "DA", "20260410"),
    makeTextEl(0x0008, 0x0050, "SH", "ACC-DDIR-2026-441"),
    makeTextEl(0x0008, 0x0080, "LO", "Cho Ray Oncology Center"),
    makeTextEl(0x0008, 0x0090, "PN", "Dr^Le^Hoang"),
    makeTextEl(0x0008, 0x1030, "LO", "CT Thorax Contrast Archive"),
    makeTextEl(0x0020, 0x000d, "UI", "1.2.826.0.1.3680043.8.498.9100"),
  ];

  const seriesItem: DicomElement[] = [
    makeUlEl(0x0004, 0x1400, 0),
    makeUsEl(0x0004, 0x1410, 0xffff),
    makeTextEl(0x0004, 0x1430, "CS", "SERIES"),
    makeUlEl(0x0004, 0x1420, 0),
    makeTextEl(0x0008, 0x0060, "CS", "CT"),
    makeTextEl(0x0020, 0x000e, "UI", "1.2.826.0.1.3680043.8.498.9101"),
    makeTextEl(0x0020, 0x0011, "IS", "1"),
  ];

  const imageItem: DicomElement[] = [
    makeUlEl(0x0004, 0x1400, 0),
    makeUsEl(0x0004, 0x1410, 0xffff),
    makeTextEl(0x0004, 0x1430, "CS", "IMAGE"),
    makeUlEl(0x0004, 0x1420, 0),
    makeTextEl(0x0004, 0x1500, "CS", "IMG00001\\SLICE001"),
    makeTextEl(0x0004, 0x1510, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeTextEl(0x0004, 0x1511, "UI", "1.2.826.0.1.3680043.8.498.9102"),
    makeTextEl(0x0020, 0x0013, "IS", "1"),
  ];

  const sqPayload = serializeSequenceItems(
    [patientItem, studyItem, seriesItem, imageItem],
    false,
    true,
  );

  const elements: DicomElement[] = [
    {
      group: 0x0002,
      element: 0x0001,
      tag: "0002,0001",
      vr: "OB",
      explicitVr: true,
      rawValue: new Uint8Array([0x00, 0x01]),
    },
    makeTextEl(0x0002, 0x0002, "UI", DICOMDIR_MEDIA_STORAGE_SOP_CLASS_UID),
    makeTextEl(0x0002, 0x0003, "UI", "1.2.826.0.1.3680043.8.498.9199"),
    makeTextEl(0x0002, 0x0010, "UI", TRANSFER_SYNTAX.EXPLICIT_VR_LE),
    makeTextEl(0x0004, 0x1130, "CS", "CHO_RAY_2026"),
    makeUlEl(0x0004, 0x1200, 0),
    makeUlEl(0x0004, 0x1202, 0),
    makeUsEl(0x0004, 0x1212, 0),
    {
      group: 0x0004,
      element: 0x1220,
      tag: "0004,1220",
      vr: "SQ",
      explicitVr: true,
      rawValue: sqPayload,
    },
  ];

  return writeDicomPart10({
    preamble: new Uint8Array(128),
    transferSyntaxUid: TRANSFER_SYNTAX.EXPLICIT_VR_LE,
    elements,
    byteLength: 0,
  });
}
