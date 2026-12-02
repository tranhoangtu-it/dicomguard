import { deriveDicomShiftDays, sha256HexBytes, shiftDicomDate } from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity } from "./types.js";

export type SvsTiffVariant = "Aperio SVS" | "OME-TIFF" | "TIFF-WSI";

export interface SvsTiffInspectResult {
  variant: SvsTiffVariant;
  endianness: "LE" | "BE";
  fileSize: number;
  ifdCount: number;
  width: number;
  height: number;
  documentName: string;
  imageDescription: string;
  make: string;
  model: string;
  software: string;
  dateTime: string;
  artist: string;
  hostComputer: string;
  hasExifIfd: boolean;
  hasGpsIfd: boolean;
  hasAssociatedLabelOrMacro: boolean;
  pixelSliceCount: number;
  pixelPayloadBytes: number;
  pixelSha256: string;
}

export interface SvsPhiFinding {
  region:
    | "document-name"
    | "image-description"
    | "aperio-svs-tag"
    | "ome-xml-metadata"
    | "artist"
    | "host-computer"
    | "datetime"
    | "device-make-model"
    | "exif-ifd"
    | "gps-ifd";
  key: string;
  byteOffset: number;
  byteLength: number;
  severity: Severity;
  action: "anonymized" | "date-shifted" | "device-retained" | "cleared-pointer";
  maskedValue: string;
  detail: string;
}

export interface SvsTiffScanResult {
  header: SvsTiffInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: SvsPhiFinding[];
}

export interface SvsDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
}

export interface SvsDeidentifyResult {
  outputBytes: Uint8Array;
  variant: SvsTiffVariant;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  findings: SvsPhiFinding[];
  pixelSha256Before: string;
  pixelSha256After: string;
  pixelPayloadPreserved: boolean;
}

interface ParsedIfdTag {
  ifdIndex: number;
  entryOffset: number;
  tag: number;
  type: number;
  count: number;
  rawValueOffsetField: number;
  dataOffset: number;
  byteLength: number;
  asciiValue?: string;
  uintValues: number[];
}

const TIFF_TYPE_SIZES: Record<number, number> = {
  1: 1, // BYTE
  2: 1, // ASCII
  3: 2, // SHORT
  4: 4, // LONG
  5: 8, // RATIONAL
  6: 1, // SBYTE
  7: 1, // UNDEFINED
  8: 2, // SSHORT
  9: 4, // SLONG
  10: 8, // SRATIONAL
  11: 4, // FLOAT
  12: 8, // DOUBLE
};

const TAG_IMAGE_WIDTH = 256;
const TAG_IMAGE_HEIGHT = 257;
const TAG_DOCUMENT_NAME = 269;
const TAG_IMAGE_DESCRIPTION = 270;
const TAG_MAKE = 271;
const TAG_MODEL = 272;
const TAG_STRIP_OFFSETS = 273;
const TAG_STRIP_BYTE_COUNTS = 279;
const TAG_PAGE_NAME = 285;
const TAG_SOFTWARE = 305;
const TAG_DATE_TIME = 306;
const TAG_ARTIST = 315;
const TAG_HOST_COMPUTER = 316;
const TAG_TILE_OFFSETS = 324;
const TAG_TILE_BYTE_COUNTS = 325;
const TAG_EXIF_IFD = 34665;
const TAG_GPS_IFD = 34853;

const asciiDecoder = new TextDecoder("latin1");
const asciiEncoder = new TextEncoder();

function readU16(bytes: Uint8Array, offset: number, le: boolean): number {
  if (offset < 0 || offset + 2 > bytes.length) return 0;
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  return le ? b0 | (b1 << 8) : (b0 << 8) | b1;
}

function readU32(bytes: Uint8Array, offset: number, le: boolean): number {
  if (offset < 0 || offset + 4 > bytes.length) return 0;
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  const b2 = bytes[offset + 2] ?? 0;
  const b3 = bytes[offset + 3] ?? 0;
  return le
    ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0
    : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
}

function writeU32(bytes: Uint8Array, offset: number, value: number, le: boolean): void {
  if (offset < 0 || offset + 4 > bytes.length) return;
  const v = value >>> 0;
  if (le) {
    bytes[offset] = v & 0xff;
    bytes[offset + 1] = (v >>> 8) & 0xff;
    bytes[offset + 2] = (v >>> 16) & 0xff;
    bytes[offset + 3] = (v >>> 24) & 0xff;
  } else {
    bytes[offset] = (v >>> 24) & 0xff;
    bytes[offset + 1] = (v >>> 16) & 0xff;
    bytes[offset + 2] = (v >>> 8) & 0xff;
    bytes[offset + 3] = v & 0xff;
  }
}

function detectEndianness(bytes: Uint8Array): "LE" | "BE" | null {
  if (bytes.length < 8) return null;
  if (bytes[0] === 0x49 && bytes[1] === 0x49 && bytes[2] === 0x2a && bytes[3] === 0x00) {
    return "LE";
  }
  if (bytes[0] === 0x4d && bytes[1] === 0x4d && bytes[2] === 0x00 && bytes[3] === 0x2a) {
    return "BE";
  }
  return null;
}

/**
 * Checks whether a buffer is a Classic TIFF / Aperio SVS / OME-TIFF digital pathology slide.
 */
export function isSvsTiffBytes(bytes: Uint8Array): boolean {
  const endian = detectEndianness(bytes);
  if (!endian) return false;
  const ifd0 = readU32(bytes, 4, endian === "LE");
  return ifd0 >= 8 && ifd0 + 2 <= bytes.length;
}

function parseTiffIfds(bytes: Uint8Array): {
  endianness: "LE" | "BE";
  ifdCount: number;
  tags: ParsedIfdTag[];
} {
  const endian = detectEndianness(bytes);
  if (!endian) {
    throw new Error("Invalid TIFF/SVS buffer: missing II\\x2a\\x00 or MM\\x00\\x2a header.");
  }
  const le = endian === "LE";
  const tags: ParsedIfdTag[] = [];
  const visited = new Set<number>();
  let ifdOffset = readU32(bytes, 4, le);
  let ifdCount = 0;

  while (
    ifdOffset >= 8 &&
    ifdOffset + 2 <= bytes.length &&
    !visited.has(ifdOffset) &&
    ifdCount < 256
  ) {
    visited.add(ifdOffset);
    const entryCount = readU16(bytes, ifdOffset, le);
    const dirEnd = ifdOffset + 2 + entryCount * 12;
    if (dirEnd > bytes.length) break;

    for (let i = 0; i < entryCount; i++) {
      const entryOffset = ifdOffset + 2 + i * 12;
      const tag = readU16(bytes, entryOffset, le);
      const type = readU16(bytes, entryOffset + 2, le);
      const count = readU32(bytes, entryOffset + 4, le);
      const rawValueOffsetField = readU32(bytes, entryOffset + 8, le);
      const unitSize = TIFF_TYPE_SIZES[type] ?? 1;
      const byteLength = count * unitSize;
      const inline = byteLength <= 4;
      const dataOffset = inline ? entryOffset + 8 : rawValueOffsetField;

      let asciiValue: string | undefined;
      if (
        type === 2 &&
        byteLength > 0 &&
        dataOffset >= 0 &&
        dataOffset + byteLength <= bytes.length
      ) {
        asciiValue = asciiDecoder
          .decode(bytes.subarray(dataOffset, dataOffset + byteLength))
          .replace(/\0+$/, "");
      }

      const uintValues: number[] = [];
      if (
        (type === 3 || type === 4) &&
        dataOffset >= 0 &&
        dataOffset + byteLength <= bytes.length
      ) {
        const cap = Math.min(count, 4096);
        for (let k = 0; k < cap; k++) {
          uintValues.push(
            type === 3
              ? readU16(bytes, dataOffset + k * 2, le)
              : readU32(bytes, dataOffset + k * 4, le),
          );
        }
      }

      tags.push({
        ifdIndex: ifdCount,
        entryOffset,
        tag,
        type,
        count,
        rawValueOffsetField,
        dataOffset,
        byteLength,
        asciiValue,
        uintValues,
      });
    }

    ifdCount += 1;
    ifdOffset = dirEnd + 4 <= bytes.length ? readU32(bytes, dirEnd, le) : 0;
  }

  return { endianness: endian, ifdCount, tags };
}

function collectPixelSlices(
  bytes: Uint8Array,
  tags: ParsedIfdTag[],
): {
  sliceCount: number;
  totalBytes: number;
  sha256: string;
} {
  const byIfd = new Map<number, Map<number, number[]>>();
  for (const t of tags) {
    if (
      t.tag === TAG_STRIP_OFFSETS ||
      t.tag === TAG_STRIP_BYTE_COUNTS ||
      t.tag === TAG_TILE_OFFSETS ||
      t.tag === TAG_TILE_BYTE_COUNTS
    ) {
      let map = byIfd.get(t.ifdIndex);
      if (!map) {
        map = new Map();
        byIfd.set(t.ifdIndex, map);
      }
      map.set(t.tag, t.uintValues);
    }
  }

  const slices: Uint8Array[] = [];
  let totalBytes = 0;
  for (const [, map] of [...byIfd.entries()].sort((a, b) => a[0] - b[0])) {
    for (const [offTag, lenTag] of [
      [TAG_STRIP_OFFSETS, TAG_STRIP_BYTE_COUNTS],
      [TAG_TILE_OFFSETS, TAG_TILE_BYTE_COUNTS],
    ] as const) {
      const offs = map.get(offTag) ?? [];
      const lens = map.get(lenTag) ?? [];
      const n = Math.min(offs.length, lens.length);
      for (let i = 0; i < n; i++) {
        const off = offs[i] ?? 0;
        const len = lens[i] ?? 0;
        if (off >= 8 && len > 0 && off + len <= bytes.length) {
          slices.push(bytes.subarray(off, off + len));
          totalBytes += len;
        }
      }
    }
  }

  const concat = new Uint8Array(totalBytes);
  let pos = 0;
  for (const slice of slices) {
    concat.set(slice, pos);
    pos += slice.length;
  }
  return {
    sliceCount: slices.length,
    totalBytes,
    sha256: sha256HexBytes(concat),
  };
}

function isAnonymizedPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  return (
    !trimmed ||
    trimmed === "ANONYMOUS" ||
    trimmed === "REDACTED" ||
    trimmed === "dicomguard" ||
    /^ANON_[a-zA-Z0-9_-]+$/.test(trimmed) ||
    trimmed === "1900:01:01 00:00:00" ||
    trimmed === "1900-01-01T00:00:00" ||
    trimmed === "01/01/1900" ||
    trimmed === "00:00:00"
  );
}

function writeAsciiFixed(
  target: Uint8Array,
  offset: number,
  byteLength: number,
  text: string,
): void {
  if (byteLength <= 0 || offset < 0 || offset + byteLength > target.length) return;
  const maxBody = Math.max(0, byteLength - 1);
  const encoded = asciiEncoder.encode(text);
  for (let i = 0; i < byteLength; i++) {
    target[offset + i] = i < maxBody && i < encoded.length ? (encoded[i] ?? 0x00) : 0x00;
  }
}

const APERIO_PHI_KEYS = new Set(["filename", "title", "user", "slide", "date", "time", "timezone"]);

function detectAperioPhiPairs(desc: string): Array<{ key: string; value: string }> {
  const hits: Array<{ key: string; value: string }> = [];
  for (const segment of desc.split("|")) {
    const eq = segment.indexOf("=");
    if (eq === -1) continue;
    const rawKey = segment.slice(0, eq).trim();
    const rawVal = segment.slice(eq + 1).trim();
    if (APERIO_PHI_KEYS.has(rawKey.toLowerCase()) && !isAnonymizedPlaceholder(rawVal)) {
      hits.push({ key: rawKey, value: rawVal });
    }
  }
  return hits;
}

function scrubAperioDescription(desc: string, profile: DicomProfile, shiftDays: number): string {
  return desc
    .split("|")
    .map((segment, idx) => {
      const eq = segment.indexOf("=");
      if (eq === -1) {
        if (idx === 0) {
          return segment.replace(/\b(?:label|macro)\b(?=\s|$)/gi, "assoc").trimEnd();
        }
        return segment;
      }
      const key = segment.slice(0, eq).trim();
      const val = segment.slice(eq + 1).trim();
      const lower = key.toLowerCase();
      if (!APERIO_PHI_KEYS.has(lower)) {
        return segment;
      }
      if (lower === "date" && profile === "retain-dates-shifted") {
        const dm = val.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
        const baseYmd = dm ? `${dm[3]}${dm[1]}${dm[2]}` : "20260410";
        const shiftedDicomDate = shiftDicomDate(baseYmd, shiftDays);
        const shiftedSlashDate = `${shiftedDicomDate.slice(4, 6)}/${shiftedDicomDate.slice(6, 8)}/${shiftedDicomDate.slice(0, 4)}`;
        return `${key} = ${shiftedSlashDate}`;
      }
      if (lower === "date") {
        return `${key} = 01/01/1900`;
      }
      if (lower === "time") {
        return `${key} = 00:00:00`;
      }
      return `${key} = ANONYMOUS`;
    })
    .join("|");
}

function detectOmePhiMatches(desc: string): Array<{ key: string; value: string }> {
  const hits: Array<{ key: string; value: string }> = [];
  const patterns: Array<[string, RegExp]> = [
    ["AcquisitionDate", /<AcquisitionDate>([^<]+)<\/AcquisitionDate>/i],
    ["Experimenter", /\b(?:FirstName|LastName|UserName|Email|Institution)="([^"]+)"/gi],
    ["Description", /<Description>([^<]+)<\/Description>/i],
  ];
  for (const [key, re] of patterns) {
    if (re.global) {
      let m: RegExpExecArray | null = re.exec(desc);
      while (m !== null) {
        const val = m[1]?.trim() ?? "";
        if (val && !isAnonymizedPlaceholder(val)) {
          hits.push({ key, value: val });
        }
        m = re.exec(desc);
      }
    } else {
      const m = desc.match(re);
      const val = m?.[1]?.trim() ?? "";
      if (val && !isAnonymizedPlaceholder(val)) {
        hits.push({ key, value: val });
      }
    }
  }
  return hits;
}

function scrubOmeDescription(desc: string, profile: DicomProfile, shiftDays: number): string {
  return desc
    .replace(/<AcquisitionDate>([^<]+)<\/AcquisitionDate>/gi, (_match, rawDate: string) => {
      if (profile === "retain-dates-shifted") {
        const m = rawDate.trim().match(/^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}:\d{2}:\d{2}))?/);
        const baseYmd = m ? `${m[1]}${m[2]}${m[3]}` : "20260410";
        const shifted = shiftDicomDate(baseYmd, shiftDays);
        const timePart = m?.[4] ?? "00:00:00";
        return `<AcquisitionDate>${shifted.slice(0, 4)}-${shifted.slice(4, 6)}-${shifted.slice(6, 8)}T${timePart}</AcquisitionDate>`;
      }
      return "<AcquisitionDate>1900-01-01T00:00:00</AcquisitionDate>";
    })
    .replace(/\b(FirstName|LastName|UserName|Email|Institution)="([^"]*)"/gi, '$1="ANONYMOUS"')
    .replace(/<Description>([^<]+)<\/Description>/gi, "<Description>REDACTED</Description>");
}

function detectVariant(tags: ParsedIfdTag[]): SvsTiffVariant {
  for (const t of tags) {
    if (t.tag === TAG_IMAGE_DESCRIPTION && t.asciiValue) {
      if (t.asciiValue.includes("<OME")) return "OME-TIFF";
      if (t.asciiValue.includes("Aperio") || t.asciiValue.includes("|AppMag")) return "Aperio SVS";
    }
  }
  return "TIFF-WSI";
}

function inspectParsed(bytes: Uint8Array): {
  parsed: ReturnType<typeof parseTiffIfds>;
  header: SvsTiffInspectResult;
} {
  const parsed = parseTiffIfds(bytes);
  const firstTagStr = (tagId: number): string =>
    parsed.tags.find((t) => t.tag === tagId && typeof t.asciiValue === "string")?.asciiValue ?? "";
  const firstTagNum = (tagId: number): number =>
    parsed.tags.find((t) => t.ifdIndex === 0 && t.tag === tagId && t.uintValues.length > 0)
      ?.uintValues[0] ?? 0;

  const hasExifIfd = parsed.tags.some((t) => t.tag === TAG_EXIF_IFD && t.rawValueOffsetField > 0);
  const hasGpsIfd = parsed.tags.some((t) => t.tag === TAG_GPS_IFD && t.rawValueOffsetField > 0);
  const hasAssociatedLabelOrMacro = parsed.tags.some(
    (t) =>
      (t.tag === TAG_IMAGE_DESCRIPTION || t.tag === TAG_PAGE_NAME) &&
      typeof t.asciiValue === "string" &&
      /(?:^|\n|\|)\s*(?:label|macro)\b/i.test(t.asciiValue),
  );
  const pixelInfo = collectPixelSlices(bytes, parsed.tags);

  return {
    parsed,
    header: {
      variant: detectVariant(parsed.tags),
      endianness: parsed.endianness,
      fileSize: bytes.length,
      ifdCount: parsed.ifdCount,
      width: firstTagNum(TAG_IMAGE_WIDTH),
      height: firstTagNum(TAG_IMAGE_HEIGHT),
      documentName: firstTagStr(TAG_DOCUMENT_NAME),
      imageDescription: firstTagStr(TAG_IMAGE_DESCRIPTION),
      make: firstTagStr(TAG_MAKE),
      model: firstTagStr(TAG_MODEL),
      software: firstTagStr(TAG_SOFTWARE),
      dateTime: firstTagStr(TAG_DATE_TIME),
      artist: firstTagStr(TAG_ARTIST),
      hostComputer: firstTagStr(TAG_HOST_COMPUTER),
      hasExifIfd,
      hasGpsIfd,
      hasAssociatedLabelOrMacro,
      pixelSliceCount: pixelInfo.sliceCount,
      pixelPayloadBytes: pixelInfo.totalBytes,
      pixelSha256: pixelInfo.sha256,
    },
  };
}

/**
 * Inspects Classic TIFF / Aperio SVS / OME-TIFF metadata and computes exact tile/strip pixel SHA-256.
 */
export function inspectSvsTiff(bytes: Uint8Array): SvsTiffInspectResult {
  return inspectParsed(bytes).header;
}

/**
 * Audits TIFF / Aperio SVS / OME-TIFF headers for pathology slide IDs, technician/author names,
 * dates, workstation hostnames, GPS/EXIF IFD pointers, and label/macro tags.
 */
export function scanSvsTiff(bytes: Uint8Array, profile: DicomProfile = "basic"): SvsTiffScanResult {
  const { parsed, header } = inspectParsed(bytes);
  const findings: SvsPhiFinding[] = [];

  for (const t of parsed.tags) {
    if (t.tag === TAG_EXIF_IFD && t.rawValueOffsetField > 0) {
      findings.push({
        region: "exif-ifd",
        key: "ExifIFD",
        byteOffset: t.entryOffset,
        byteLength: 12,
        severity: "high",
        action: "cleared-pointer",
        maskedValue: `offset=${t.rawValueOffsetField}`,
        detail:
          "EXIF sub-IFD pointer can store microscope operator timestamps and camera serial metadata.",
      });
    } else if (t.tag === TAG_GPS_IFD && t.rawValueOffsetField > 0) {
      findings.push({
        region: "gps-ifd",
        key: "GPSIFD",
        byteOffset: t.entryOffset,
        byteLength: 12,
        severity: "critical",
        action: "cleared-pointer",
        maskedValue: `offset=${t.rawValueOffsetField}`,
        detail: "GPS sub-IFD pointer exposes facility geographic coordinates.",
      });
    } else if (
      t.tag === TAG_DOCUMENT_NAME &&
      t.asciiValue &&
      !isAnonymizedPlaceholder(t.asciiValue)
    ) {
      findings.push({
        region: "document-name",
        key: "DocumentName",
        byteOffset: t.dataOffset,
        byteLength: t.byteLength,
        severity: "critical",
        action: "anonymized",
        maskedValue: maskDicomValue(t.asciiValue),
        detail: "Slide DocumentName embeds accession/case filename identifier.",
      });
    } else if (t.tag === TAG_ARTIST && t.asciiValue && !isAnonymizedPlaceholder(t.asciiValue)) {
      findings.push({
        region: "artist",
        key: "Artist",
        byteOffset: t.dataOffset,
        byteLength: t.byteLength,
        severity: "critical",
        action: "anonymized",
        maskedValue: maskDicomValue(t.asciiValue),
        detail: "TIFF Artist tag exposes pathologist or scanner operator name.",
      });
    } else if (
      t.tag === TAG_HOST_COMPUTER &&
      t.asciiValue &&
      !isAnonymizedPlaceholder(t.asciiValue)
    ) {
      findings.push({
        region: "host-computer",
        key: "HostComputer",
        byteOffset: t.dataOffset,
        byteLength: t.byteLength,
        severity: "high",
        action: "anonymized",
        maskedValue: maskDicomValue(t.asciiValue),
        detail: "TIFF HostComputer exposes hospital workstation/scanner hostname.",
      });
    } else if (
      t.tag === TAG_DATE_TIME &&
      t.asciiValue &&
      !isAnonymizedPlaceholder(t.asciiValue) &&
      profile === "basic"
    ) {
      findings.push({
        region: "datetime",
        key: "DateTime",
        byteOffset: t.dataOffset,
        byteLength: t.byteLength,
        severity: "high",
        action: "anonymized",
        maskedValue: maskDicomValue(t.asciiValue),
        detail: "TIFF DateTime reveals exact slide acquisition timestamp.",
      });
    } else if (
      (t.tag === TAG_MAKE || t.tag === TAG_MODEL || t.tag === TAG_SOFTWARE) &&
      t.asciiValue &&
      !isAnonymizedPlaceholder(t.asciiValue) &&
      profile !== "retain-device"
    ) {
      const label = t.tag === TAG_MAKE ? "Make" : t.tag === TAG_MODEL ? "Model" : "Software";
      findings.push({
        region: "device-make-model",
        key: label,
        byteOffset: t.dataOffset,
        byteLength: t.byteLength,
        severity: "low",
        action: "anonymized",
        maskedValue: maskDicomValue(t.asciiValue),
        detail: `TIFF ${label} device provenance string.`,
      });
    } else if (t.tag === TAG_IMAGE_DESCRIPTION && t.asciiValue) {
      const aperioHits = detectAperioPhiPairs(t.asciiValue);
      for (const hit of aperioHits) {
        if (hit.key.toLowerCase() === "date" && profile === "retain-dates-shifted") {
          continue;
        }
        findings.push({
          region: "aperio-svs-tag",
          key: `Aperio.${hit.key}`,
          byteOffset: t.dataOffset,
          byteLength: t.byteLength,
          severity:
            hit.key.toLowerCase() === "date" || hit.key.toLowerCase() === "time"
              ? "high"
              : "critical",
          action: "anonymized",
          maskedValue: maskDicomValue(hit.value),
          detail: `Aperio SVS ImageDescription embeds key ${hit.key}.`,
        });
      }
      const omeHits = detectOmePhiMatches(t.asciiValue);
      for (const hit of omeHits) {
        if (hit.key === "AcquisitionDate" && profile === "retain-dates-shifted") {
          continue;
        }
        findings.push({
          region: "ome-xml-metadata",
          key: `OME.${hit.key}`,
          byteOffset: t.dataOffset,
          byteLength: t.byteLength,
          severity: "high",
          action: "anonymized",
          maskedValue: maskDicomValue(hit.value),
          detail: `OME-TIFF XML metadata embeds ${hit.key}.`,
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
 * De-identifies TIFF / Aperio SVS / OME-TIFF metadata in-place so IFD offsets and every tile/strip
 * pixel record remain bit-for-bit identical (`pixelPayloadPreserved: true`).
 */
export function deidentifySvsTiff(
  bytes: Uint8Array,
  options: SvsDeidentifyOptions = {},
): SvsDeidentifyResult {
  const profile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-svs-key";
  const scanBefore = scanSvsTiff(bytes, profile);
  const { parsed, header } = inspectParsed(bytes);
  const subjectKey = header.documentName || header.artist || "svs-slide";
  const shiftDays = deriveDicomShiftDays(secret, subjectKey);
  const out = new Uint8Array(bytes);
  const le = parsed.endianness === "LE";

  for (const t of parsed.tags) {
    if (t.tag === TAG_EXIF_IFD || t.tag === TAG_GPS_IFD) {
      writeU32(out, t.entryOffset + 8, 0, le);
      continue;
    }
    if (t.type !== 2 || !t.asciiValue || t.byteLength <= 0) {
      continue;
    }
    if (t.tag === TAG_DOCUMENT_NAME || t.tag === TAG_ARTIST || t.tag === TAG_HOST_COMPUTER) {
      writeAsciiFixed(out, t.dataOffset, t.byteLength, "ANONYMOUS");
    } else if (t.tag === TAG_MAKE || t.tag === TAG_MODEL || t.tag === TAG_SOFTWARE) {
      if (profile !== "retain-device") {
        writeAsciiFixed(
          out,
          t.dataOffset,
          t.byteLength,
          t.tag === TAG_SOFTWARE ? "dicomguard" : "ANONYMOUS",
        );
      }
    } else if (t.tag === TAG_DATE_TIME) {
      const m = t.asciiValue.match(/^(\d{4}):(\d{2}):(\d{2})(?:\s+(\d{2}:\d{2}:\d{2}))?/);
      let nextDt = "1900:01:01 00:00:00";
      if (profile === "retain-dates-shifted" && m) {
        const shifted = shiftDicomDate(`${m[1]}${m[2]}${m[3]}`, shiftDays);
        nextDt = `${shifted.slice(0, 4)}:${shifted.slice(4, 6)}:${shifted.slice(6, 8)} ${m[4] ?? "00:00:00"}`;
      }
      writeAsciiFixed(out, t.dataOffset, t.byteLength, nextDt);
    } else if (t.tag === TAG_IMAGE_DESCRIPTION) {
      let nextDesc = t.asciiValue;
      if (nextDesc.includes("<OME")) {
        nextDesc = scrubOmeDescription(nextDesc, profile, shiftDays);
      } else if (nextDesc.includes("Aperio") || nextDesc.includes("|")) {
        nextDesc = scrubAperioDescription(nextDesc, profile, shiftDays);
      }
      if (nextDesc !== t.asciiValue) {
        writeAsciiFixed(out, t.dataOffset, t.byteLength, nextDesc);
      }
    }
  }

  const scanAfter = scanSvsTiff(out, profile);
  return {
    outputBytes: out,
    variant: scanAfter.header.variant,
    fileSize: out.length,
    scoreBefore: scanBefore.score,
    scoreAfter: scanAfter.score,
    gradeAfter: scanAfter.grade,
    findings: scanBefore.findings,
    pixelSha256Before: scanBefore.header.pixelSha256,
    pixelSha256After: scanAfter.header.pixelSha256,
    pixelPayloadPreserved: scanBefore.header.pixelSha256 === scanAfter.header.pixelSha256,
  };
}

/**
 * Generates a valid synthetic binary Aperio SVS whole-slide pathology TIFF fixture containing
 * realistic specimen PHI alongside a 256-byte tiled pathology strip for zero-loss verification.
 */
export function buildSampleSvsBytes(): Uint8Array {
  const imageDesc =
    "Aperio Image Library v12.4.6\r\n40960x30720 [0,100 40960x30720] (240x240) J2K/YUV16 Q=70|AppMag = 40|MPP = 0.2520|Date = 04/10/2026|Time = 14:22:10|User = PathLab_Dr_Tran|Title = BIOPSY-LN-2026-0842|Filename = B26-0842_Nguyen_Thi_Mai.svs|Slide = S-8842|label 2048x1024\0";
  const docName = "B26-0842_Nguyen_Thi_Mai.svs\0";
  const make = "Leica Biosystems\0";
  const model = "Aperio GT 450 DX\0";
  const software = "Aperio Controller 12.4\0";
  const dateTime = "2026:04:10 14:22:10\0";
  const artist = "Dr. Tran Hoang Tu / Pathology\0";
  const host = "WSI-SCANNER-HCMC-02.hospital.local\0";

  // 14 IFD entries in IFD0
  const entryCount = 14;
  const ifdOffset = 8;
  const dirSize = 2 + entryCount * 12 + 4;
  let cursor = ifdOffset + dirSize;

  const docNameBytes = asciiEncoder.encode(docName);
  const imageDescBytes = asciiEncoder.encode(imageDesc);
  const makeBytes = asciiEncoder.encode(make);
  const modelBytes = asciiEncoder.encode(model);
  const softwareBytes = asciiEncoder.encode(software);
  const dateTimeBytes = asciiEncoder.encode(dateTime);
  const artistBytes = asciiEncoder.encode(artist);
  const hostBytes = asciiEncoder.encode(host);

  const strPayloads = [
    { tag: TAG_DOCUMENT_NAME, bytes: docNameBytes },
    { tag: TAG_IMAGE_DESCRIPTION, bytes: imageDescBytes },
    { tag: TAG_MAKE, bytes: makeBytes },
    { tag: TAG_MODEL, bytes: modelBytes },
    { tag: TAG_SOFTWARE, bytes: softwareBytes },
    { tag: TAG_DATE_TIME, bytes: dateTimeBytes },
    { tag: TAG_ARTIST, bytes: artistBytes },
    { tag: TAG_HOST_COMPUTER, bytes: hostBytes },
  ];

  const dataOffsets = new Map<number, number>();
  for (const item of strPayloads) {
    dataOffsets.set(item.tag, cursor);
    cursor += item.bytes.length;
  }
  const offsetOf = (tag: number): number => dataOffsets.get(tag) ?? 0;

  const pixelOffset = cursor;
  const pixelBytes = new Uint8Array(256);
  for (let i = 0; i < pixelBytes.length; i++) {
    pixelBytes[i] = (i * 29 + 11) & 0xff;
  }
  cursor += pixelBytes.length;

  const out = new Uint8Array(cursor);
  // TIFF LE header: II 0x002A offset=8
  out[0] = 0x49;
  out[1] = 0x49;
  out[2] = 0x2a;
  out[3] = 0x00;
  writeU32(out, 4, ifdOffset, true);

  // Entry count (u16 LE)
  out[ifdOffset] = entryCount & 0xff;
  out[ifdOffset + 1] = (entryCount >>> 8) & 0xff;

  const writeEntry = (
    idx: number,
    tag: number,
    type: number,
    count: number,
    valueOrOffset: number,
  ): void => {
    const off = ifdOffset + 2 + idx * 12;
    out[off] = tag & 0xff;
    out[off + 1] = (tag >>> 8) & 0xff;
    out[off + 2] = type & 0xff;
    out[off + 3] = (type >>> 8) & 0xff;
    writeU32(out, off + 4, count, true);
    writeU32(out, off + 8, valueOrOffset, true);
  };

  let idx = 0;
  writeEntry(idx++, TAG_IMAGE_WIDTH, 4, 1, 40960);
  writeEntry(idx++, TAG_IMAGE_HEIGHT, 4, 1, 30720);
  writeEntry(idx++, TAG_DOCUMENT_NAME, 2, docNameBytes.length, offsetOf(TAG_DOCUMENT_NAME));
  writeEntry(
    idx++,
    TAG_IMAGE_DESCRIPTION,
    2,
    imageDescBytes.length,
    offsetOf(TAG_IMAGE_DESCRIPTION),
  );
  writeEntry(idx++, TAG_MAKE, 2, makeBytes.length, offsetOf(TAG_MAKE));
  writeEntry(idx++, TAG_MODEL, 2, modelBytes.length, offsetOf(TAG_MODEL));
  writeEntry(idx++, TAG_STRIP_OFFSETS, 4, 1, pixelOffset);
  writeEntry(idx++, TAG_STRIP_BYTE_COUNTS, 4, 1, pixelBytes.length);
  writeEntry(idx++, TAG_SOFTWARE, 2, softwareBytes.length, offsetOf(TAG_SOFTWARE));
  writeEntry(idx++, TAG_DATE_TIME, 2, dateTimeBytes.length, offsetOf(TAG_DATE_TIME));
  writeEntry(idx++, TAG_ARTIST, 2, artistBytes.length, offsetOf(TAG_ARTIST));
  writeEntry(idx++, TAG_HOST_COMPUTER, 2, hostBytes.length, offsetOf(TAG_HOST_COMPUTER));
  writeEntry(idx++, TAG_EXIF_IFD, 4, 1, 8); // synthetic non-zero EXIF pointer
  writeEntry(idx++, TAG_GPS_IFD, 4, 1, 8); // synthetic non-zero GPS pointer

  // Next IFD = 0
  writeU32(out, ifdOffset + 2 + entryCount * 12, 0, true);

  for (const item of strPayloads) {
    out.set(item.bytes, offsetOf(item.tag));
  }
  out.set(pixelBytes, pixelOffset);

  return out;
}
