import { formatTagHex, isPrivateGroup } from "./dictionary.js";
import { type DicomElement, type ParsedDicom, TRANSFER_SYNTAX } from "./types.js";

const LONG_EXPLICIT_VRS = new Set([
  "OB",
  "OD",
  "OF",
  "OL",
  "OV",
  "OW",
  "SQ",
  "SV",
  "UC",
  "UN",
  "UR",
  "UT",
  "UV",
]);
const TEXT_VRS = new Set([
  "AE",
  "AS",
  "CS",
  "DA",
  "DS",
  "DT",
  "IS",
  "LO",
  "LT",
  "PN",
  "SH",
  "ST",
  "TM",
  "UC",
  "UR",
  "UT",
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

export function padDicomBytes(bytes: Uint8Array, vr: string): Uint8Array {
  if (bytes.length % 2 === 0) return bytes;
  const padded = new Uint8Array(bytes.length + 1);
  padded.set(bytes, 0);
  padded[bytes.length] = TEXT_VRS.has(vr) ? 0x20 : 0x00;
  return padded;
}

export function encodeDicomText(value: string, vr: string): Uint8Array {
  return padDicomBytes(textEncoder.encode(value), vr);
}

export function decodeDicomText(bytes: Uint8Array, vr: string): string {
  if (bytes.length === 0) return "";
  let end = bytes.length;
  if (vr === "UI") {
    while (end > 0 && (bytes[end - 1] === 0x00 || bytes[end - 1] === 0x20)) end -= 1;
  } else {
    while (end > 0 && (bytes[end - 1] === 0x20 || bytes[end - 1] === 0x00)) end -= 1;
  }
  return textDecoder.decode(bytes.subarray(0, end));
}

export function formatElementPreview(el: DicomElement): string {
  if (el.tag === "7FE0,0010") {
    return `<PixelData ${el.rawValue.length} bytes>`;
  }
  if (el.vr === "SQ") {
    return `<Sequence ${el.rawValue.length} bytes>`;
  }
  if (el.vr === "UL" && el.rawValue.length === 4) {
    const view = new DataView(el.rawValue.buffer, el.rawValue.byteOffset, 4);
    return String(view.getUint32(0, true));
  }
  if (el.vr === "US" && el.rawValue.length === 2) {
    const view = new DataView(el.rawValue.buffer, el.rawValue.byteOffset, 2);
    return String(view.getUint16(0, true));
  }
  if (TEXT_VRS.has(el.vr) || el.vr === "UI") {
    return decodeDicomText(el.rawValue, el.vr);
  }
  const hexSample = Array.from(el.rawValue.subarray(0, 12))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
  return el.rawValue.length > 12 ? `${hexSample}... (${el.rawValue.length} B)` : hexSample;
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = "";
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(bytes[offset + i] ?? 0);
  }
  return out;
}

function scanEncapsulatedFragmentsEnd(
  bytes: Uint8Array,
  startOffset: number,
  littleEndian: boolean,
): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = startOffset;

  while (offset + 8 <= bytes.length) {
    const g = view.getUint16(offset, littleEndian);
    const e = view.getUint16(offset + 2, littleEndian);
    const len = view.getUint32(offset + 4, littleEndian);
    if (g !== 0xfffe) {
      return scanUndefinedLengthEnd(bytes, startOffset, littleEndian);
    }
    offset += 8;
    if (e === 0xe0dd) {
      return offset;
    }
    if (e === 0xe000 && len !== 0xffffffff) {
      offset = Math.min(bytes.length, offset + len);
      continue;
    }
    return scanUndefinedLengthEnd(bytes, startOffset, littleEndian);
  }
  return bytes.length;
}

function scanUndefinedLengthEnd(
  bytes: Uint8Array,
  startOffset: number,
  littleEndian: boolean,
): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = startOffset;
  let depth = 0;

  while (offset + 8 <= bytes.length) {
    const g = view.getUint16(offset, littleEndian);
    const e = view.getUint16(offset + 2, littleEndian);
    const len = view.getUint32(offset + 4, littleEndian);

    if (g === 0xfffe) {
      if (e === 0xe000) {
        offset += 8;
        if (len === 0xffffffff) {
          depth += 1;
        } else {
          offset = Math.min(bytes.length, offset + len);
        }
        continue;
      }
      if (e === 0xe00d) {
        offset += 8;
        if (depth > 0) depth -= 1;
        continue;
      }
      if (e === 0xe0dd) {
        offset += 8;
        if (depth === 0) {
          return offset;
        }
        depth -= 1;
        continue;
      }
    }
    offset += 2;
  }
  return bytes.length;
}

function inferDefaultVr(group: number, element: number): string {
  const hex = formatTagHex(group, element);
  if (hex === "7FE0,0010") return "OW";
  if (element === 0x0000) return "UL";
  if (group === 0x0028 && element < 0x0300) return element === 0x0004 ? "CS" : "US";
  if (hex === "0028,0301") return "CS";
  if (hex.endsWith(",0010") && isPrivateGroup(group)) return "LO";
  return "UN";
}

function isExplicitVrCode(bytes: Uint8Array, offset: number): boolean {
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  return b0 >= 65 && b0 <= 90 && b1 >= 65 && b1 <= 90;
}

function scanItemDelimitationEnd(
  bytes: Uint8Array,
  startOffset: number,
  littleEndian: boolean,
): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = startOffset;
  let depth = 0;

  while (offset + 8 <= bytes.length) {
    const g = view.getUint16(offset, littleEndian);
    const e = view.getUint16(offset + 2, littleEndian);
    const len = view.getUint32(offset + 4, littleEndian);

    if (g === 0xfffe) {
      if (e === 0xe000) {
        offset += 8;
        if (len === 0xffffffff) {
          depth += 1;
        } else {
          offset = Math.min(bytes.length, offset + len);
        }
        continue;
      }
      if (e === 0xe00d) {
        if (depth === 0) return offset;
        depth -= 1;
        offset += 8;
        continue;
      }
      if (e === 0xe0dd) {
        if (depth === 0) return offset;
        depth -= 1;
        offset += 8;
        continue;
      }
    }
    offset += 2;
  }
  return bytes.length;
}

export function parseDatasetElements(
  input: Uint8Array,
  startOffset: number,
  endOffset: number,
  implicitVr: boolean,
  littleEndian: boolean,
): DicomElement[] {
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const elements: DicomElement[] = [];
  let offset = startOffset;

  while (offset + 8 <= endOffset) {
    const group = view.getUint16(offset, littleEndian);
    const element = view.getUint16(offset + 2, littleEndian);
    const tag = formatTagHex(group, element);

    if (group === 0xfffe) {
      offset += 8;
      continue;
    }

    let vr = "UN";
    let explicitVr = false;
    let length = 0;
    let valStart = offset + 8;
    let undefinedLength = false;

    if (!implicitVr && isExplicitVrCode(input, offset + 4)) {
      vr = readAscii(input, offset + 4, 2);
      explicitVr = true;
      if (LONG_EXPLICIT_VRS.has(vr)) {
        if (offset + 12 > endOffset) break;
        length = view.getUint32(offset + 8, littleEndian);
        valStart = offset + 12;
      } else {
        length = view.getUint16(offset + 6, littleEndian);
        valStart = offset + 8;
      }
    } else {
      vr = inferDefaultVr(group, element);
      length = view.getUint32(offset + 4, littleEndian);
      valStart = offset + 8;
    }

    let valEnd = valStart;
    if (length === 0xffffffff) {
      undefinedLength = true;
      valEnd =
        tag === "7FE0,0010"
          ? scanEncapsulatedFragmentsEnd(input, valStart, littleEndian)
          : scanUndefinedLengthEnd(input, valStart, littleEndian);
      valEnd = Math.min(endOffset, valEnd);
    } else {
      valEnd = Math.min(endOffset, valStart + length);
    }

    const rawValue = new Uint8Array(input.subarray(valStart, valEnd));
    elements.push({
      group,
      element,
      tag,
      vr,
      explicitVr,
      rawValue,
      undefinedLength,
      isPrivate: isPrivateGroup(group),
    });
    offset = valEnd;
  }

  return elements;
}

/**
 * Parses sequence item datasets (`FFFE,E000` ... `FFFE,E00D`/`E0DD`) from a `VR = "SQ"` element buffer.
 */
export function parseSequenceItems(
  rawValue: Uint8Array,
  implicitVr: boolean,
  littleEndian: boolean,
): DicomElement[][] | null {
  if (rawValue.length === 0) return [];
  const view = new DataView(rawValue.buffer, rawValue.byteOffset, rawValue.byteLength);
  const items: DicomElement[][] = [];
  let offset = 0;

  while (offset + 8 <= rawValue.length) {
    const g = view.getUint16(offset, littleEndian);
    const e = view.getUint16(offset + 2, littleEndian);
    const len = view.getUint32(offset + 4, littleEndian);
    if (g !== 0xfffe) {
      return null;
    }
    offset += 8;
    if (e === 0xe0dd) {
      break;
    }
    if (e !== 0xe000) {
      return null;
    }
    let itemEnd: number;
    let nextOffset: number;
    if (len === 0xffffffff) {
      itemEnd = scanItemDelimitationEnd(rawValue, offset, littleEndian);
      const hasDelim =
        itemEnd + 8 <= rawValue.length &&
        view.getUint16(itemEnd, littleEndian) === 0xfffe &&
        view.getUint16(itemEnd + 2, littleEndian) === 0xe00d;
      nextOffset = hasDelim ? itemEnd + 8 : itemEnd;
    } else {
      itemEnd = Math.min(rawValue.length, offset + len);
      nextOffset = itemEnd;
    }
    items.push(parseDatasetElements(rawValue, offset, itemEnd, implicitVr, littleEndian));
    offset = nextOffset;
  }

  return items;
}

/**
 * Serializes DICOM sequence items into an explicit-length `VR = "SQ"` payload (`FFFE,E000` item headers).
 */
export function serializeSequenceItems(
  items: DicomElement[][],
  implicitVr: boolean,
  littleEndian: boolean,
): Uint8Array {
  const itemChunks: Uint8Array[] = [];
  let total = 0;

  for (const itemEls of items) {
    const sorted = [...itemEls].sort((a, b) =>
      a.group !== b.group ? a.group - b.group : a.element - b.element,
    );
    const serializedEls = sorted.map((el) => serializeElement(el, littleEndian, !implicitVr));
    const bodyLen = serializedEls.reduce((sum, c) => sum + c.length, 0);
    const chunk = new Uint8Array(8 + bodyLen);
    const view = new DataView(chunk.buffer);
    view.setUint16(0, 0xfffe, littleEndian);
    view.setUint16(2, 0xe000, littleEndian);
    view.setUint32(4, bodyLen, littleEndian);
    let cursor = 8;
    for (const s of serializedEls) {
      chunk.set(s, cursor);
      cursor += s.length;
    }
    itemChunks.push(chunk);
    total += chunk.length;
  }

  const out = new Uint8Array(total);
  let cursor = 0;
  for (const c of itemChunks) {
    out.set(c, cursor);
    cursor += c.length;
  }
  return out;
}

/**
 * Parses a binary DICOM Part 10 buffer (`128`-byte preamble + `"DICM"`).
 */
export function parseDicomPart10(input: Uint8Array): ParsedDicom {
  if (input.length < 132 || readAscii(input, 128, 4) !== "DICM") {
    throw new Error("Invalid DICOM Part 10 binary: missing 128-byte preamble + 'DICM' header.");
  }

  const preamble = new Uint8Array(input.subarray(0, 128));
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const elements: DicomElement[] = [];

  let offset = 132;
  let transferSyntaxUid: string = TRANSFER_SYNTAX.EXPLICIT_VR_LE;

  // Group 0002 File Meta Information is always Explicit VR Little Endian
  while (offset + 8 <= input.length) {
    const group = view.getUint16(offset, true);
    if (group !== 0x0002) break;
    const element = view.getUint16(offset + 2, true);
    const vr = readAscii(input, offset + 4, 2);
    let len = 0;
    let valStart = offset + 8;

    if (LONG_EXPLICIT_VRS.has(vr)) {
      if (offset + 12 > input.length) break;
      len = view.getUint32(offset + 8, true);
      valStart = offset + 12;
    } else {
      len = view.getUint16(offset + 6, true);
      valStart = offset + 8;
    }

    const valEnd = Math.min(input.length, valStart + len);
    const rawValue = new Uint8Array(input.subarray(valStart, valEnd));
    const tag = formatTagHex(group, element);

    if (tag === "0002,0010") {
      transferSyntaxUid = decodeDicomText(rawValue, "UI").trim() || TRANSFER_SYNTAX.EXPLICIT_VR_LE;
    }

    elements.push({
      group,
      element,
      tag,
      vr,
      explicitVr: true,
      rawValue,
      isPrivate: false,
    });
    offset = valEnd;
  }

  const implicitVr = transferSyntaxUid === TRANSFER_SYNTAX.IMPLICIT_VR_LE;
  const littleEndian = transferSyntaxUid !== TRANSFER_SYNTAX.EXPLICIT_VR_BE;
  elements.push(...parseDatasetElements(input, offset, input.length, implicitVr, littleEndian));

  return {
    preamble,
    transferSyntaxUid,
    elements,
    byteLength: input.length,
  };
}

function serializeElement(
  el: DicomElement,
  littleEndian: boolean,
  forceExplicit: boolean,
): Uint8Array {
  const useExplicit = forceExplicit || el.explicitVr;
  const payload = el.undefinedLength ? el.rawValue : padDicomBytes(el.rawValue, el.vr);
  const encodedLen = el.undefinedLength ? 0xffffffff : payload.length;

  let headerLen = 8;
  if (useExplicit && LONG_EXPLICIT_VRS.has(el.vr)) {
    headerLen = 12;
  }

  const out = new Uint8Array(headerLen + payload.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, el.group, littleEndian);
  view.setUint16(2, el.element, littleEndian);

  if (useExplicit) {
    out[4] = el.vr.charCodeAt(0) || 85;
    out[5] = el.vr.charCodeAt(1) || 78;
    if (headerLen === 12) {
      view.setUint16(6, 0, littleEndian);
      view.setUint32(8, encodedLen, littleEndian);
    } else {
      view.setUint16(6, encodedLen, littleEndian);
    }
  } else {
    view.setUint32(4, encodedLen, littleEndian);
  }

  out.set(payload, headerLen);
  return out;
}

/**
 * Serializes a ParsedDicom structure back to a standards-compliant Part 10 buffer,
 * automatically recomputing `(0002,0000)` FileMetaInformationGroupLength and preserving PixelData bytes.
 */
export function writeDicomPart10(parsed: ParsedDicom): Uint8Array {
  const implicitVr = parsed.transferSyntaxUid === TRANSFER_SYNTAX.IMPLICIT_VR_LE;
  const littleEndian = parsed.transferSyntaxUid !== TRANSFER_SYNTAX.EXPLICIT_VR_BE;

  const metaOthers = parsed.elements
    .filter((el) => el.group === 0x0002 && el.element !== 0x0000)
    .sort((a, b) => a.element - b.element);
  const metaChunks = metaOthers.map((el) => serializeElement(el, true, true));
  const metaBodyLen = metaChunks.reduce((sum, c) => sum + c.length, 0);

  const groupLenBytes = new Uint8Array(4);
  new DataView(groupLenBytes.buffer).setUint32(0, metaBodyLen, true);
  const groupLenEl: DicomElement = {
    group: 0x0002,
    element: 0x0000,
    tag: "0002,0000",
    vr: "UL",
    explicitVr: true,
    rawValue: groupLenBytes,
  };
  const groupLenChunk = serializeElement(groupLenEl, true, true);

  const datasetEls = parsed.elements
    .filter((el) => el.group !== 0x0002)
    .sort((a, b) => (a.group !== b.group ? a.group - b.group : a.element - b.element));
  const dataChunks = datasetEls.map((el) => serializeElement(el, littleEndian, !implicitVr));

  const totalLen =
    132 +
    groupLenChunk.length +
    metaBodyLen +
    dataChunks.reduce((sum, chunk) => sum + chunk.length, 0);

  const out = new Uint8Array(totalLen);
  if (parsed.preamble.length === 128) {
    out.set(parsed.preamble, 0);
  }
  out.set(textEncoder.encode("DICM"), 128);

  let cursor = 132;
  out.set(groupLenChunk, cursor);
  cursor += groupLenChunk.length;
  for (const c of metaChunks) {
    out.set(c, cursor);
    cursor += c.length;
  }
  for (const c of dataChunks) {
    out.set(c, cursor);
    cursor += c.length;
  }
  return out;
}

function makeEl(group: number, element: number, vr: string, value: string): DicomElement {
  return {
    group,
    element,
    tag: formatTagHex(group, element),
    vr,
    explicitVr: true,
    rawValue: encodeDicomText(value, vr),
    isPrivate: isPrivateGroup(group),
  };
}

function makeUint16El(group: number, element: number, value: number): DicomElement {
  const rawValue = new Uint8Array(2);
  new DataView(rawValue.buffer).setUint16(0, value, true);
  return {
    group,
    element,
    tag: formatTagHex(group, element),
    vr: "US",
    explicitVr: true,
    rawValue,
  };
}

/**
 * Builds a deterministic binary DICOM Part 10 sample buffer with synthetic PHI and 16x16 PixelData.
 */
export function buildSampleDicomBytes(
  preset: "ct-chest" | "ultrasound-burned" | "sr-report" = "ct-chest",
  overrides?: {
    sopUid?: string;
    studyUid?: string;
    seriesUid?: string;
    instanceNumber?: string;
  },
): Uint8Array {
  if (preset === "sr-report") {
    const sopUid = overrides?.sopUid ?? "1.2.826.0.1.3680043.8.498.9501";
    const studyUid = overrides?.studyUid ?? "1.2.826.0.1.3680043.8.498.9500";
    const seriesUid = overrides?.seriesUid ?? "1.2.826.0.1.3680043.8.498.9502";
    const conceptCode = serializeSequenceItems(
      [
        [
          makeEl(0x0008, 0x0100, "SH", "59776-5"),
          makeEl(0x0008, 0x0102, "SH", "LN"),
          makeEl(0x0008, 0x0104, "LO", "Procedure Findings"),
        ],
      ],
      false,
      true,
    );
    const contentSeq = serializeSequenceItems(
      [
        [
          {
            group: 0x0040,
            element: 0xa043,
            tag: "0040,A043",
            vr: "SQ",
            explicitVr: true,
            rawValue: conceptCode,
          },
          makeEl(0x0040, 0xa123, "PN", "Carter^Elena^M"),
          makeEl(0x0040, 0xa124, "UI", "1.2.826.0.1.3680043.8.498.9599"),
          makeEl(0x0040, 0xa120, "DT", "20260418093000"),
          makeEl(
            0x0040,
            0xa160,
            "UT",
            "Impression: Patient: Carter, Elena (MRN-SR-9910) DOB 1979-08-24 has a 14.2 mm RUL nodule (SUVmax 6.4). Follow up Dr. Marcus Vance (dr.vance@clinic.org, 415-555-0192).",
          ),
        ],
      ],
      false,
      true,
    );
    const srElements: DicomElement[] = [
      {
        group: 0x0002,
        element: 0x0001,
        tag: "0002,0001",
        vr: "OB",
        explicitVr: true,
        rawValue: new Uint8Array([0x00, 0x01]),
      },
      makeEl(0x0002, 0x0002, "UI", "1.2.840.10008.5.1.4.1.1.88.11"),
      makeEl(0x0002, 0x0003, "UI", sopUid),
      makeEl(0x0002, 0x0010, "UI", TRANSFER_SYNTAX.EXPLICIT_VR_LE),
      makeEl(0x0008, 0x0005, "CS", "ISO_IR 192"),
      makeEl(0x0008, 0x0016, "UI", "1.2.840.10008.5.1.4.1.1.88.11"),
      makeEl(0x0008, 0x0018, "UI", sopUid),
      makeEl(0x0008, 0x0020, "DA", "20260418"),
      makeEl(0x0008, 0x0023, "DA", "20260418"),
      makeEl(0x0008, 0x0050, "SH", "ACC-SR-9910"),
      makeEl(0x0008, 0x0060, "CS", "SR"),
      makeEl(0x0008, 0x0080, "LO", "St. Jude Radiology Center"),
      makeEl(0x0010, 0x0010, "PN", "Carter^Elena^M"),
      makeEl(0x0010, 0x0020, "LO", "MRN-SR-9910"),
      makeEl(0x0010, 0x0030, "DA", "19790824"),
      makeEl(
        0x0010,
        0x4000,
        "LT",
        "Patient: Elena Carter | Prior CT showed HU +42 L4-L5; email dr.vance@clinic.org",
      ),
      makeEl(0x0020, 0x000d, "UI", studyUid),
      makeEl(0x0020, 0x000e, "UI", seriesUid),
      makeEl(0x0040, 0xa027, "LO", "St. Jude Radiology Dept"),
      makeEl(0x0040, 0xa075, "PN", "Vance^Marcus^MD"),
      {
        group: 0x0040,
        element: 0xa730,
        tag: "0040,A730",
        vr: "SQ",
        explicitVr: true,
        rawValue: contentSeq,
      },
    ];
    return writeDicomPart10({
      preamble: new Uint8Array(128),
      transferSyntaxUid: TRANSFER_SYNTAX.EXPLICIT_VR_LE,
      elements: srElements,
      byteLength: 0,
    });
  }

  const isUs = preset === "ultrasound-burned";
  const sopUid =
    overrides?.sopUid ??
    (isUs ? "1.2.826.0.1.3680043.8.498.9001" : "1.2.826.0.1.3680043.8.498.1001");
  const studyUid =
    overrides?.studyUid ??
    (isUs ? "1.2.826.0.1.3680043.8.498.9000" : "1.2.826.0.1.3680043.8.498.1000");
  const seriesUid =
    overrides?.seriesUid ??
    (isUs ? "1.2.826.0.1.3680043.8.498.9002" : "1.2.826.0.1.3680043.8.498.1002");

  // 16x16 16-bit synthetic grayscale gradient pixel buffer (512 bytes)
  const pixelBytes = new Uint8Array(16 * 16 * 2);
  const pixView = new DataView(pixelBytes.buffer);
  for (let i = 0; i < 256; i++) {
    pixView.setUint16(i * 2, (i * 17) & 0x0fff, true);
  }

  const elements: DicomElement[] = [
    {
      group: 0x0002,
      element: 0x0001,
      tag: "0002,0001",
      vr: "OB",
      explicitVr: true,
      rawValue: new Uint8Array([0x00, 0x01]),
    },
    makeEl(0x0002, 0x0002, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeEl(0x0002, 0x0003, "UI", sopUid),
    makeEl(0x0002, 0x0010, "UI", TRANSFER_SYNTAX.EXPLICIT_VR_LE),
    makeEl(0x0002, 0x0012, "UI", "1.2.826.0.1.3680043.9.9999"),
    makeEl(0x0008, 0x0005, "CS", "ISO_IR 192"),
    makeEl(0x0008, 0x0008, "CS", isUs ? "DERIVED\\SECONDARY\\SCREEN" : "ORIGINAL\\PRIMARY\\AXIAL"),
    makeEl(0x0008, 0x0016, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeEl(0x0008, 0x0018, "UI", sopUid),
    makeEl(0x0008, 0x0020, "DA", "20260418"),
    makeEl(0x0008, 0x0030, "TM", "091530"),
    makeEl(0x0008, 0x0050, "SH", isUs ? "ACC-US-7741" : "ACC-CT-4410"),
    makeEl(0x0008, 0x0060, "CS", isUs ? "US" : "CT"),
    makeEl(0x0008, 0x0080, "LO", "St. Jude General Hospital"),
    makeEl(0x0008, 0x0090, "PN", "Vance^Marcus^MD"),
    makeEl(0x0008, 0x1030, "LO", isUs ? "OB/GYN Pelvic Screen" : "CT Thorax With Contrast"),
    makeEl(0x0009, 0x0010, "LO", "DICOMGUARD_VENDOR_EXT"),
    makeEl(0x0009, 0x1010, "LT", "InternalClinicNote: Dr. Vance follow-up"),
    makeEl(0x0010, 0x0010, "PN", isUs ? "Nguyen^Minh^An" : "Carter^Elena^M"),
    makeEl(0x0010, 0x0020, "LO", isUs ? "MRN-VN-88420" : "MRN-US-55192"),
    makeEl(0x0010, 0x0030, "DA", "19790824"),
    makeEl(0x0010, 0x0040, "CS", "F"),
    makeEl(0x0010, 0x1040, "LO", "742 Evergreen Terrace, Suite 4B, Austin TX 78701"),
    makeEl(0x0010, 0x2154, "SH", "+1-512-555-0148"),
    makeEl(0x0018, 0x1000, "LO", "SN-SIEMENS-884210"),
    makeEl(0x0020, 0x000d, "UI", studyUid),
    makeEl(0x0020, 0x000e, "UI", seriesUid),
    makeEl(0x0020, 0x0010, "SH", "STUDY-2026-09"),
    ...(overrides?.instanceNumber ? [makeEl(0x0020, 0x0013, "IS", overrides.instanceNumber)] : []),
    makeUint16El(0x0028, 0x0002, 1),
    makeEl(0x0028, 0x0004, "CS", "MONOCHROME2"),
    makeUint16El(0x0028, 0x0010, 16),
    makeUint16El(0x0028, 0x0011, 16),
    makeUint16El(0x0028, 0x0100, 16),
    makeUint16El(0x0028, 0x0101, 12),
    makeUint16El(0x0028, 0x0102, 11),
    makeUint16El(0x0028, 0x0103, 0),
    makeEl(0x0028, 0x0301, "CS", isUs ? "YES" : "NO"),
    {
      group: 0x7fe0,
      element: 0x0010,
      tag: "7FE0,0010",
      vr: "OW",
      explicitVr: true,
      rawValue: pixelBytes,
    },
  ];

  return writeDicomPart10({
    preamble: new Uint8Array(128),
    transferSyntaxUid: TRANSFER_SYNTAX.EXPLICIT_VR_LE,
    elements,
    byteLength: 0,
  });
}

/**
 * Builds an encapsulated compressed JPEG Lossless DICOM Part 10 sample (`1.2.840.10008.1.2.4.70`)
 * whose compressed frame intentionally contains embedded `0xFFFE,0xE0DD` trap bytes.
 */
export function buildSampleEncapsulatedDicomBytes(): Uint8Array {
  // Compressed JPEG frame payload containing literal LE (FFFE,E0DD, 0) trap sequence inside frame
  const compressedFrame = new Uint8Array([
    0xff, 0xd8, 0x11, 0x22, 0xfe, 0xff, 0xdd, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x33, 0x44, 0xfe, 0xff,
    0xff, 0xd9,
  ]);
  const encapRaw = new Uint8Array(8 + 8 + compressedFrame.length + 8);
  const encapView = new DataView(encapRaw.buffer);
  // Basic Offset Table (empty)
  encapView.setUint16(0, 0xfffe, true);
  encapView.setUint16(2, 0xe000, true);
  encapView.setUint32(4, 0, true);
  // Frame 1 item
  encapView.setUint16(8, 0xfffe, true);
  encapView.setUint16(10, 0xe000, true);
  encapView.setUint32(12, compressedFrame.length, true);
  encapRaw.set(compressedFrame, 16);
  // Sequence Delimitation Item
  const delimOff = 16 + compressedFrame.length;
  encapView.setUint16(delimOff, 0xfffe, true);
  encapView.setUint16(delimOff + 2, 0xe0dd, true);
  encapView.setUint32(delimOff + 4, 0, true);

  const elements: DicomElement[] = [
    {
      group: 0x0002,
      element: 0x0001,
      tag: "0002,0001",
      vr: "OB",
      explicitVr: true,
      rawValue: new Uint8Array([0x00, 0x01]),
    },
    makeEl(0x0002, 0x0002, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeEl(0x0002, 0x0003, "UI", "1.2.826.0.1.3680043.8.498.8101"),
    makeEl(0x0002, 0x0010, "UI", "1.2.840.10008.1.2.4.70"),
    makeEl(0x0008, 0x0016, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeEl(0x0008, 0x0018, "UI", "1.2.826.0.1.3680043.8.498.8101"),
    makeEl(0x0008, 0x0060, "CS", "CT"),
    makeEl(0x0009, 0x0010, "LO", "DICOMGUARD_VENDOR_EXT"),
    makeEl(0x0009, 0x1010, "LT", "Encapsulated compressed study note"),
    makeEl(0x0010, 0x0010, "PN", "Vance^Compressed^Test"),
    makeEl(0x0010, 0x0020, "LO", "MRN-ENCAP-9001"),
    makeEl(0x0020, 0x000d, "UI", "1.2.826.0.1.3680043.8.498.8100"),
    makeEl(0x0020, 0x000e, "UI", "1.2.826.0.1.3680043.8.498.8102"),
    makeUint16El(0x0028, 0x0002, 1),
    makeEl(0x0028, 0x0004, "CS", "MONOCHROME2"),
    makeUint16El(0x0028, 0x0010, 16),
    makeUint16El(0x0028, 0x0011, 16),
    makeUint16El(0x0028, 0x0100, 16),
    {
      group: 0x7fe0,
      element: 0x0010,
      tag: "7FE0,0010",
      vr: "OB",
      explicitVr: true,
      rawValue: encapRaw,
      undefinedLength: true,
    },
  ];

  return writeDicomPart10({
    preamble: new Uint8Array(128),
    transferSyntaxUid: "1.2.840.10008.1.2.4.70",
    elements,
    byteLength: 0,
  });
}

/**
 * Builds an Explicit VR Little Endian DICOM Part 10 sample containing nested PHI, UIDs, and
 * odd-group private tags inside `0008,1115` ReferencedSeriesSequence (`VR = "SQ"`).
 */
export function buildSampleSequenceDicomBytes(): Uint8Array {
  const itemElements: DicomElement[] = [
    makeEl(0x0008, 0x0050, "SH", "ACC-SEQ-8812"),
    makeEl(0x0008, 0x0090, "PN", "Lin^Rachel^MD"),
    makeEl(0x0009, 0x1001, "LT", "NestedVendorNote: secret"),
    makeEl(0x0020, 0x000e, "UI", "1.2.826.0.1.3680043.8.498.7502"),
  ];
  const sqPayload = serializeSequenceItems([itemElements], false, true);

  const pixelBytes = new Uint8Array(16 * 16 * 2);
  const pixView = new DataView(pixelBytes.buffer);
  for (let i = 0; i < 256; i++) {
    pixView.setUint16(i * 2, (i * 23) & 0x0fff, true);
  }

  const elements: DicomElement[] = [
    {
      group: 0x0002,
      element: 0x0001,
      tag: "0002,0001",
      vr: "OB",
      explicitVr: true,
      rawValue: new Uint8Array([0x00, 0x01]),
    },
    makeEl(0x0002, 0x0002, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeEl(0x0002, 0x0003, "UI", "1.2.826.0.1.3680043.8.498.7501"),
    makeEl(0x0002, 0x0010, "UI", TRANSFER_SYNTAX.EXPLICIT_VR_LE),
    makeEl(0x0008, 0x0016, "UI", "1.2.840.10008.5.1.4.1.1.2"),
    makeEl(0x0008, 0x0018, "UI", "1.2.826.0.1.3680043.8.498.7501"),
    makeEl(0x0008, 0x0060, "CS", "CT"),
    {
      group: 0x0008,
      element: 0x1115,
      tag: "0008,1115",
      vr: "SQ",
      explicitVr: true,
      rawValue: sqPayload,
    },
    makeEl(0x0010, 0x0010, "PN", "Miller^Owen^T"),
    makeEl(0x0010, 0x0020, "LO", "MRN-SEQ-4021"),
    makeEl(0x0020, 0x000d, "UI", "1.2.826.0.1.3680043.8.498.7500"),
    makeEl(0x0020, 0x000e, "UI", "1.2.826.0.1.3680043.8.498.7502"),
    makeUint16El(0x0028, 0x0002, 1),
    makeEl(0x0028, 0x0004, "CS", "MONOCHROME2"),
    makeUint16El(0x0028, 0x0010, 16),
    makeUint16El(0x0028, 0x0011, 16),
    makeUint16El(0x0028, 0x0100, 16),
    {
      group: 0x7fe0,
      element: 0x0010,
      tag: "7FE0,0010",
      vr: "OW",
      explicitVr: true,
      rawValue: pixelBytes,
    },
  ];

  return writeDicomPart10({
    preamble: new Uint8Array(128),
    transferSyntaxUid: TRANSFER_SYNTAX.EXPLICIT_VR_LE,
    elements,
    byteLength: 0,
  });
}
