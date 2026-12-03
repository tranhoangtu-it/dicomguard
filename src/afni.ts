import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  sha256HexBytes,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore, maskDicomValue } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface AfniAttribute {
  type: "string-attribute" | "integer-attribute" | "float-attribute";
  name: string;
  count: number;
  rawValue: string;
  stringValue?: string;
}

export interface AfniHeaderInspectResult {
  format: "afni-head";
  typestring: string;
  templateSpace: string;
  dimensions: number[];
  delta: number[];
  origin: number[];
  orientSpecific: number[];
  brickTypes: number[];
  brickCount: number;
  attributeCount: number;
  hasIjkToDicomReal: boolean;
  idcodeString: string;
  idcodeDate: string;
  noteCount: number;
  attributes: AfniAttribute[];
  headerSha256: string;
}

export interface AfniPhiFinding {
  attribute: string;
  kind: "history" | "note" | "idcode" | "date" | "parent-path" | "label" | "phi-pattern";
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface AfniScanResult {
  header: AfniHeaderInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: AfniPhiFinding[];
}

export interface AfniDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
  stripHistory?: boolean;
  stripNotes?: boolean;
}

export interface AfniDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedIdcodes: number;
  clearedNotes: number;
  redactedAttributes: number;
  geometryPreserved: boolean;
  findings: AfniPhiFinding[];
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const GEOMETRIC_ATTRIBUTES = new Set([
  "DATASET_RANK",
  "DATASET_DIMENSIONS",
  "TYPESTRING",
  "SCENE_DATA",
  "ORIENT_SPECIFIC",
  "ORIGIN",
  "DELTA",
  "IJK_TO_DICOM",
  "IJK_TO_DICOM_REAL",
  "BRICK_TYPES",
  "BRICK_FLOAT_FACS",
  "BRICK_STATS",
  "TAXIS_NUMS",
  "TAXIS_FLOATS",
  "TAXIS_OFFSETS",
  "BYTEORDER_STRING",
  "TEMPLATE_SPACE",
  "TAGSET_FLOATS",
  "TAGSET_NUM",
]);

const IDCODE_ATTRIBUTES = new Set(["IDCODE_STRING", "IDCODE_ANAT_PARENT", "IDCODE_WARP_PARENT"]);

const SAFE_LABEL_PLACEHOLDER_PATTERNS = [
  /^\[redacted\]$/i,
  /^redacted$/i,
  /^anonymous(?:_[a-z0-9_+.-]+)?$/i,
  /^afni_brick$/i,
  /^dicomguard:/i,
];

const PHI_INLINE_PATTERNS: Array<{ name: string; re: RegExp; severity: Severity }> = [
  { name: "email", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, severity: "high" },
  { name: "ssn", re: /\b\d{3}-\d{2}-\d{4}\b/, severity: "critical" },
  { name: "phone", re: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/, severity: "high" },
  {
    name: "mrn",
    re: /(?:^|[^a-z0-9])(?:mrn|patient[\s_-]?id|subject[\s_-]?id|pt[\s_-]?id)\s*[:=#-]?\s*[A-Za-z0-9-]{3,}/i,
    severity: "critical",
  },
  {
    name: "patient-tag",
    re: /(?:^|[^a-z])(?:patient|subject|dob|birth|physician|doctor|hospital|clinic|institution)(?:[^a-z]|$)/i,
    severity: "high",
  },
  {
    name: "filepath",
    re: /(?:\/(?:home|users|data|patients|studies|mnt)\/|[A-Za-z]:\\(?:Users|Data|Patients)\\)/i,
    severity: "high",
  },
  { name: "user-host", re: /\[[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:/, severity: "medium" },
  {
    name: "iso-date",
    re: /\b(?:19|20)\d{2}[-/](?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\d|3[01])\b/,
    severity: "medium",
  },
];

const CLEANED_HISTORY_TEXT =
  "[dicomguard] HISTORY_NOTE scrubbed (user/host paths and CLI history removed)";
const CLEANED_NOTE_TEXT = "[REDACTED]";

function decodeInput(input: Uint8Array | string): { text: string; bytes: Uint8Array } {
  if (typeof input === "string") {
    return { text: input, bytes: utf8Encoder.encode(input) };
  }
  return { text: utf8Decoder.decode(input), bytes: input };
}

export function isAfniHeadText(text: string): boolean {
  const sample = text.slice(0, 4096);
  return (
    /(?:^|\r?\n)type\s*=\s*(?:string|integer|float)-attribute\b/m.test(sample) &&
    /(?:^|\r?\n)name\s*=\s*[A-Z0-9_]+\b/m.test(sample)
  );
}

export function isAfniHeadBytes(bytes: Uint8Array): boolean {
  const headSlice = utf8Decoder.decode(bytes.subarray(0, Math.min(bytes.byteLength, 4096)));
  return isAfniHeadText(headSlice);
}

function unescapeAfniRawString(rawBlock: string): string {
  const trimmed = rawBlock.replace(/\r?\n$/, "");
  const withoutQuote = trimmed.startsWith("'") ? trimmed.slice(1) : trimmed;
  return withoutQuote.endsWith("~") ? withoutQuote.slice(0, -1) : withoutQuote;
}

function parseNumericArray(rawValue: string): number[] {
  const tokens = rawValue
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 0);
  const nums: number[] = [];
  for (const token of tokens) {
    const n = Number(token);
    if (Number.isFinite(n)) {
      nums.push(n);
    }
  }
  return nums;
}

function parseAfniAttributes(text: string): AfniAttribute[] {
  const lines = text.split(/\r?\n/);
  const attributes: AfniAttribute[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]?.trim() ?? "";
    const typeMatch = /^type\s*=\s*(string-attribute|integer-attribute|float-attribute)\s*$/.exec(
      line,
    );
    if (!typeMatch) {
      i++;
      continue;
    }
    const attrType = typeMatch[1] as AfniAttribute["type"];
    const nameLine = (lines[i + 1] ?? "").trim();
    const countLine = (lines[i + 2] ?? "").trim();
    const nameMatch = /^name\s*=\s*([A-Za-z0-9_]+)\s*$/.exec(nameLine);
    const countMatch = /^count\s*=\s*(\d+)\s*$/.exec(countLine);
    const name = nameMatch?.[1];
    const countRaw = countMatch?.[1];
    if (!name || !countRaw) {
      i++;
      continue;
    }

    const count = Number.parseInt(countRaw, 10);
    i += 3;

    const valueLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i] ?? "";
      if (/^type\s*=\s*(?:string|integer|float)-attribute\s*$/.test(cur.trim())) {
        break;
      }
      valueLines.push(cur);
      i++;
    }

    while (valueLines.length > 0 && valueLines[valueLines.length - 1]?.trim() === "") {
      valueLines.pop();
    }

    const rawValue = valueLines.join("\n");
    const attr: AfniAttribute = {
      type: attrType,
      name,
      count,
      rawValue,
    };
    if (attrType === "string-attribute") {
      attr.stringValue = unescapeAfniRawString(rawValue);
    }
    attributes.push(attr);
  }

  return attributes;
}

function serializeAfniAttributes(attributes: AfniAttribute[]): string {
  const blocks = attributes.map((attr) => {
    if (attr.type === "string-attribute") {
      const body = attr.stringValue ?? unescapeAfniRawString(attr.rawValue);
      const wireBody = `${body}~`;
      const byteCount = utf8Encoder.encode(wireBody).byteLength;
      return `type = string-attribute\nname = ${attr.name}\ncount = ${byteCount}\n'${wireBody}\n`;
    }
    return `type = ${attr.type}\nname = ${attr.name}\ncount = ${attr.count}\n${attr.rawValue}\n`;
  });
  return `${blocks.join("\n")}\n`;
}

function findSensitivePattern(value: string): { name: string; severity: Severity } | null {
  for (const p of PHI_INLINE_PATTERNS) {
    if (p.re.test(value)) {
      return { name: p.name, severity: p.severity };
    }
  }
  return null;
}

function classifyAfniAttributePhi(
  attr: AfniAttribute,
  profile: DicomProfile,
): AfniPhiFinding | null {
  if (GEOMETRIC_ATTRIBUTES.has(attr.name) || attr.type !== "string-attribute") {
    return null;
  }

  const val = (attr.stringValue ?? "").trim();
  if (!val) {
    return null;
  }
  if (SAFE_LABEL_PLACEHOLDER_PATTERNS.some((re) => re.test(val))) {
    return null;
  }

  if (attr.name === "HISTORY_NOTE") {
    if (val === CLEANED_HISTORY_TEXT) {
      return null;
    }
    return {
      attribute: attr.name,
      kind: "history",
      severity: "high",
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail:
        "HISTORY_NOTE frequently leaks operator username, workstation hostname, timestamps, and file paths",
    };
  }

  if (attr.name.startsWith("NOTE_NUMBER_")) {
    if (val === CLEANED_NOTE_TEXT) {
      return null;
    }
    return {
      attribute: attr.name,
      kind: "note",
      severity: "high",
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail: `${attr.name} stores free-text study or subject notes`,
    };
  }

  if (attr.name === "IDCODE_DATE") {
    if (/^DG_SHIFTED_/.test(val)) {
      return null;
    }
    return {
      attribute: attr.name,
      kind: "date",
      severity: "medium",
      action: profile === "retain-dates-shifted" ? "date-shifted" : "redacted",
      maskedValue: maskDicomValue(val),
      detail: "IDCODE_DATE records dataset creation timestamp",
    };
  }

  if (IDCODE_ATTRIBUTES.has(attr.name)) {
    if (/^1\.2\.826\.0\.1\.3680043\.8\.498\./.test(val) || /^DG_ID_/.test(val)) {
      return null;
    }
    return {
      attribute: attr.name,
      kind: "idcode",
      severity: "high",
      action: "uid-remapped",
      maskedValue: maskDicomValue(val),
      detail: `${attr.name} embeds a traceable AFNI unique dataset identifier`,
    };
  }

  if (
    attr.name === "ANAT_PARENT_NAME" ||
    attr.name === "WARP_PARENT_NAME" ||
    attr.name === "DATASET_NAME"
  ) {
    return {
      attribute: attr.name,
      kind: "parent-path",
      severity: "high",
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail: `${attr.name} can expose subject identifiers or filesystem paths`,
    };
  }

  if (attr.name === "LABEL_1" || attr.name === "LABEL_2" || attr.name === "BRICK_LABS") {
    const hit = findSensitivePattern(val);
    if (hit) {
      return {
        attribute: attr.name,
        kind: "label",
        severity: hit.severity,
        action: "redacted",
        maskedValue: maskDicomValue(val),
        detail: `${attr.name} matches sensitive PHI pattern (${hit.name})`,
      };
    }
    return null;
  }

  const lowerName = attr.name.toLowerCase();
  if (
    lowerName.includes("patient") ||
    lowerName.includes("subject") ||
    lowerName.includes("physician") ||
    lowerName.includes("institution") ||
    lowerName.includes("operator") ||
    lowerName.includes("mrn") ||
    lowerName.includes("dob")
  ) {
    return {
      attribute: attr.name,
      kind: "phi-pattern",
      severity: "critical",
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail: `Custom AFNI attribute ${attr.name} is named after direct clinical/subject PHI`,
    };
  }

  const hit = findSensitivePattern(val);
  if (hit) {
    return {
      attribute: attr.name,
      kind: "phi-pattern",
      severity: hit.severity,
      action: "redacted",
      maskedValue: maskDicomValue(val),
      detail: `Attribute ${attr.name} matches sensitive pattern (${hit.name})`,
    };
  }

  return null;
}

function shiftAfniIdcodeDate(raw: string, shiftDays: number): string {
  const digits = raw.replace(/\D/g, "");
  if (digits.length >= 8) {
    const ymd = digits.slice(0, 8);
    if (/^(19|20)\d{6}$/.test(ymd)) {
      return `DG_SHIFTED_${shiftDicomDate(ymd, shiftDays)}`;
    }
  }
  const parsed = Date.parse(raw);
  if (Number.isFinite(parsed)) {
    const dt = new Date(parsed);
    const y = dt.getUTCFullYear();
    const m = String(dt.getUTCMonth() + 1).padStart(2, "0");
    const d = String(dt.getUTCDate()).padStart(2, "0");
    return `DG_SHIFTED_${shiftDicomDate(`${y}${m}${d}`, shiftDays)}`;
  }
  return "DG_SHIFTED_20000101";
}

function deriveAfniIdcode(original: string, secret: string): string {
  const uid = deriveDicomUid(original, secret);
  const compact = uid.replace(/\./g, "").slice(-16);
  return `DG_ID_${compact}`;
}

export function inspectAfniHead(input: Uint8Array | string): AfniHeaderInspectResult {
  const { text, bytes } = decodeInput(input);
  if (!isAfniHeadText(text)) {
    throw new Error("Invalid AFNI .HEAD header: missing type/name attribute declarations");
  }

  const attributes = parseAfniAttributes(text);
  const byName = new Map<string, AfniAttribute>();
  for (const attr of attributes) {
    byName.set(attr.name, attr);
  }

  const rankNums = parseNumericArray(byName.get("DATASET_RANK")?.rawValue ?? "");
  const dimensions = parseNumericArray(byName.get("DATASET_DIMENSIONS")?.rawValue ?? "").slice(
    0,
    3,
  );
  const delta = parseNumericArray(byName.get("DELTA")?.rawValue ?? "").slice(0, 3);
  const origin = parseNumericArray(byName.get("ORIGIN")?.rawValue ?? "").slice(0, 3);
  const orientSpecific = parseNumericArray(byName.get("ORIENT_SPECIFIC")?.rawValue ?? "").slice(
    0,
    3,
  );
  const brickTypes = parseNumericArray(byName.get("BRICK_TYPES")?.rawValue ?? "");
  const noteCount = attributes.filter((a) => a.name.startsWith("NOTE_NUMBER_")).length;

  return {
    format: "afni-head",
    typestring: byName.get("TYPESTRING")?.stringValue ?? "",
    templateSpace: byName.get("TEMPLATE_SPACE")?.stringValue ?? "",
    dimensions,
    delta,
    origin,
    orientSpecific,
    brickTypes,
    brickCount: rankNums[1] ?? brickTypes.length,
    attributeCount: attributes.length,
    hasIjkToDicomReal: byName.has("IJK_TO_DICOM_REAL") || byName.has("IJK_TO_DICOM"),
    idcodeString: byName.get("IDCODE_STRING")?.stringValue ?? "",
    idcodeDate: byName.get("IDCODE_DATE")?.stringValue ?? "",
    noteCount,
    attributes,
    headerSha256: sha256HexBytes(bytes),
  };
}

export function scanAfniHead(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): AfniScanResult {
  const header = inspectAfniHead(input);
  const findings: AfniPhiFinding[] = [];
  for (const attr of header.attributes) {
    const finding = classifyAfniAttributePhi(attr, profile);
    if (finding) {
      findings.push(finding);
    }
  }
  const score = computeScanScore(findings.map((f) => ({ severity: f.severity })));
  return {
    header,
    score: score.score,
    grade: score.grade,
    compliant: findings.length === 0,
    findings,
  };
}

export function deidentifyAfniHead(
  input: Uint8Array | string,
  options: AfniDeidentifyOptions = {},
): AfniDeidentifyResult {
  const profile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-default-secret";
  const stripHistory = options.stripHistory ?? true;
  const stripNotes = options.stripNotes ?? true;
  const vault = createEmptyVault(profile, options.vault);

  const before = scanAfniHead(input, profile);
  const shiftDays = deriveDicomShiftDays(before.header.idcodeString || "afni-head", secret);

  let remappedIdcodes = 0;
  let clearedNotes = 0;
  let redactedAttributes = 0;

  const updatedAttributes: AfniAttribute[] = [];

  for (const attr of before.header.attributes) {
    const finding = classifyAfniAttributePhi(attr, profile);
    if (!finding) {
      updatedAttributes.push(attr);
      continue;
    }

    const val = (attr.stringValue ?? "").trim();

    if (finding.kind === "history") {
      if (!stripHistory) {
        updatedAttributes.push(attr);
        continue;
      }
      clearedNotes++;
      updatedAttributes.push({
        ...attr,
        stringValue: CLEANED_HISTORY_TEXT,
        rawValue: `'${CLEANED_HISTORY_TEXT}~`,
      });
      continue;
    }

    if (finding.kind === "note") {
      if (!stripNotes) {
        updatedAttributes.push(attr);
        continue;
      }
      clearedNotes++;
      updatedAttributes.push({
        ...attr,
        stringValue: CLEANED_NOTE_TEXT,
        rawValue: `'${CLEANED_NOTE_TEXT}~`,
      });
      continue;
    }

    if (finding.kind === "idcode") {
      const mapped = vault.uidMap[val] ?? deriveAfniIdcode(val, secret);
      vault.uidMap[val] = mapped;
      remappedIdcodes++;
      updatedAttributes.push({
        ...attr,
        stringValue: mapped,
        rawValue: `'${mapped}~`,
      });
      continue;
    }

    if (finding.kind === "date") {
      const replacement =
        profile === "retain-dates-shifted" ? shiftAfniIdcodeDate(val, shiftDays) : "[REDACTED]";
      redactedAttributes++;
      updatedAttributes.push({
        ...attr,
        stringValue: replacement,
        rawValue: `'${replacement}~`,
      });
      continue;
    }

    if (
      attr.name === "ANAT_PARENT_NAME" ||
      attr.name === "WARP_PARENT_NAME" ||
      attr.name === "DATASET_NAME"
    ) {
      redactedAttributes++;
      const placeholder =
        attr.name === "ANAT_PARENT_NAME"
          ? "ANONYMOUS_ANAT+orig"
          : attr.name === "WARP_PARENT_NAME"
            ? "ANONYMOUS_WARP+tlrc"
            : "ANONYMOUS_DATASET";
      updatedAttributes.push({
        ...attr,
        stringValue: placeholder,
        rawValue: `'${placeholder}~`,
      });
      continue;
    }

    redactedAttributes++;
    const replacement = attr.name.toLowerCase().includes("name") ? "ANONYMOUS" : "[REDACTED]";
    updatedAttributes.push({
      ...attr,
      stringValue: replacement,
      rawValue: `'${replacement}~`,
    });
  }

  const outputText = serializeAfniAttributes(updatedAttributes);
  const outputBytes = utf8Encoder.encode(outputText);
  const after = scanAfniHead(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const geometryPreserved =
    JSON.stringify(before.header.dimensions) === JSON.stringify(after.header.dimensions) &&
    JSON.stringify(before.header.delta) === JSON.stringify(after.header.delta) &&
    JSON.stringify(before.header.origin) === JSON.stringify(after.header.origin) &&
    JSON.stringify(before.header.orientSpecific) === JSON.stringify(after.header.orientSpecific) &&
    JSON.stringify(before.header.brickTypes) === JSON.stringify(after.header.brickTypes);

  return {
    outputText,
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedIdcodes,
    clearedNotes,
    redactedAttributes,
    geometryPreserved,
    findings: before.findings,
    vault: signedVault,
  };
}

function afniStringBlock(name: string, value: string): string {
  const wire = `${value}~`;
  const count = utf8Encoder.encode(wire).byteLength;
  return `type = string-attribute\nname = ${name}\ncount = ${count}\n'${wire}\n`;
}

export function buildSampleAfniHeadText(): string {
  const blocks = [
    afniStringBlock("TYPESTRING", "3DIM_HEAD_ANAT"),
    afniStringBlock("TEMPLATE_SPACE", "ORIG"),
    "type = integer-attribute\nname = DATASET_RANK\ncount = 8\n3 1 0 0 0 0 0 0\n",
    "type = integer-attribute\nname = DATASET_DIMENSIONS\ncount = 5\n64 64 32 0 0\n",
    "type = integer-attribute\nname = SCENE_DATA\ncount = 8\n0 2 0 -999 -999 -999 -999 -999\n",
    "type = integer-attribute\nname = ORIENT_SPECIFIC\ncount = 3\n1 2 4\n",
    "type = float-attribute\nname = ORIGIN\ncount = 3\n-95.5 -112.0 -54.0\n",
    "type = float-attribute\nname = DELTA\ncount = 3\n2.0 2.0 3.0\n",
    "type = float-attribute\nname = IJK_TO_DICOM_REAL\ncount = 12\n-2.0 0.0 0.0 95.5 0.0 -2.0 0.0 112.0 0.0 0.0 3.0 -54.0\n",
    "type = integer-attribute\nname = BRICK_TYPES\ncount = 1\n1\n",
    "type = float-attribute\nname = BRICK_FLOAT_FACS\ncount = 1\n0.0\n",
    "type = float-attribute\nname = BRICK_STATS\ncount = 2\n0.0 1842.0\n",
    afniStringBlock("BYTEORDER_STRING", "LSB_FIRST"),
    afniStringBlock("IDCODE_STRING", "AFNI_K9xP2mQzR7vL4nW8cT1yB3"),
    afniStringBlock("IDCODE_DATE", "Wed May 14 09:42:18 2026"),
    afniStringBlock("IDCODE_ANAT_PARENT", "AFNI_P4tG6jH8sK2mN5qV9xZ1cA"),
    afniStringBlock("ANAT_PARENT_NAME", "/data/patients/MRN-88412/Vance_Eleanor_T1+orig"),
    afniStringBlock("DATASET_NAME", "Vance_Eleanor_MRN88412_MPRAGE"),
    afniStringBlock("LABEL_1", "T1_Anat_Patient_Vance_Eleanor"),
    afniStringBlock("BRICK_LABS", "T1_Signal"),
    afniStringBlock(
      "HISTORY_NOTE",
      "[drhouse@ppth-workstation04: Wed May 14 09:42:18 2026] to3d -prefix Vance_Eleanor_MRN88412 /data/patients/MRN-88412/dicoms/*.dcm ; Dr. Emily Brooks (555-814-2901)",
    ),
    afniStringBlock(
      "NOTE_NUMBER_001",
      "Patient Eleanor Vance (MRN-88412, DOB 1932-08-14) scanned at St. Jude Imaging Center; contact e.brooks@stjude-clinic.org",
    ),
  ];
  return `${blocks.join("\n")}\n`;
}

export function buildSampleAfniHeadBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleAfniHeadText());
}
