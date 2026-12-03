import {
  createEmptyVault,
  deriveDicomShiftDays,
  deriveDicomUid,
  shiftDicomDate,
  signUidVault,
} from "./crypto-lite.js";
import { computeScanScore } from "./deidentify.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

export interface AecgInspectResult {
  format: "aecg";
  documentIdRoot: string;
  documentIdExt: string;
  effectiveTime: string;
  leadCodes: string[];
  sampleScale: string;
  sampleIncrement: string;
  digitsCount: number;
  subjectName: string;
  subjectId: string;
  birthDate: string;
  authorName: string;
}

export interface AecgPhiFinding {
  field: string;
  severity: Severity;
  action: "redacted" | "uid-remapped" | "date-shifted";
  maskedValue: string;
  detail: string;
}

export interface AecgScanResult {
  header: AecgInspectResult;
  score: number;
  grade: DicomFileScanResult["grade"];
  compliant: boolean;
  findings: AecgPhiFinding[];
}

export interface AecgDeidentifyOptions {
  profile?: DicomProfile;
  secret?: string;
  vault?: UidVaultData;
}

export interface AecgDeidentifyResult {
  outputText: string;
  outputBytes: Uint8Array;
  fileSize: number;
  scoreBefore: number;
  scoreAfter: number;
  gradeAfter: DicomFileScanResult["grade"];
  remappedUids: number;
  redactedKeys: number;
  waveformPreserved: boolean;
  findings: AecgPhiFinding[];
  vault: UidVaultData;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const SAFE_PLACEHOLDERS = [
  /^\[redacted\]$/i,
  /^anonymous$/i,
  /^anonymized$/i,
  /^subj-redacted$/i,
  /^19000101(?:0{6})?$/,
];

function toText(input: Uint8Array | string): string {
  return typeof input === "string" ? input : utf8Decoder.decode(input);
}

function isSafePlaceholder(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (/^2\.25\.\d+$/.test(trimmed)) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(trimmed));
}

function maskPreview(val: string): string {
  const trimmed = val.trim();
  if (trimmed.length <= 4) return "*".repeat(trimmed.length);
  return `${trimmed.slice(0, 2)}${"*".repeat(Math.min(10, trimmed.length - 4))}${trimmed.slice(-2)}`;
}

function normalizeTagText(xml: string, tagName: string): string {
  const m = xml.match(new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)</${tagName}>`, "i"));
  return m?.[1]
    ? m[1]
        .replace(/<[^>]+>/g, " ")
        .replace(/\s+/g, " ")
        .trim()
    : "";
}

/**
 * Checks whether ASCII text is an HL7 v3 Annotated ECG (aECG) XML document.
 */
export function isAecgText(text: string): boolean {
  return /<AnnotatedECG\b/i.test(text) && (/<series\b/i.test(text) || /<component\b/i.test(text));
}

/**
 * Checks whether raw bytes start with an HL7 v3 Annotated ECG XML payload.
 */
export function isAecgBytes(bytes: Uint8Array): boolean {
  return isAecgText(utf8Decoder.decode(bytes.subarray(0, Math.min(4096, bytes.byteLength))));
}

/**
 * Extracts header identifiers, demographic fields, and ECG physics metadata from HL7 aECG XML.
 */
export function inspectAecg(input: Uint8Array | string): AecgInspectResult {
  const xml = toText(input);
  const idMatch = xml.match(/<AnnotatedECG\b[\s\S]*?<id\b([^>]*)\/?>/i);
  const attrs = idMatch?.[1] ?? "";
  const rootMatch = attrs.match(/\broot=["']([^"']+)["']/i);
  const extMatch = attrs.match(/\bextension=["']([^"']+)["']/i);

  const effMatch =
    xml.match(/<effectiveTime\b[^>]*>[\s\S]*?<low\b[^>]*\bvalue=["']([^"']+)["']/i) ??
    xml.match(/<effectiveTime\b[^>]*\bvalue=["']([^"']+)["']/i);

  const leadCodes = [...xml.matchAll(/<code\b[^>]*\bcode=["'](MDC_ECG_LEAD_[^"']+)["']/gi)].map(
    (m) => m[1] ?? "",
  );

  const scaleMatch = xml.match(/<scale\b([^>]*)\/?>/i);
  const scaleVal = scaleMatch?.[1]?.match(/\bvalue=["']([^"']+)["']/i)?.[1] ?? "";
  const scaleUnit = scaleMatch?.[1]?.match(/\bunit=["']([^"']+)["']/i)?.[1] ?? "";
  const sampleScale = scaleVal ? `${scaleVal} ${scaleUnit}`.trim() : "";

  const incMatch = xml.match(/<increment\b([^>]*)\/?>/i);
  const incVal = incMatch?.[1]?.match(/\bvalue=["']([^"']+)["']/i)?.[1] ?? "";
  const incUnit = incMatch?.[1]?.match(/\bunit=["']([^"']+)["']/i)?.[1] ?? "";
  const sampleIncrement = incVal ? `${incVal} ${incUnit}`.trim() : "";

  const digitsMatches = [...xml.matchAll(/<digits\b[^>]*>([^<]+)<\/digits>/gi)];
  const digitsCount = digitsMatches.reduce(
    (sum, m) => sum + (m[1]?.trim().split(/\s+/).filter(Boolean).length ?? 0),
    0,
  );

  const subjectBlock = xml.match(/<subject\b[\s\S]*?<\/subject>/i)?.[0] ?? "";
  const subjectName = normalizeTagText(subjectBlock, "name");
  const subjIdAttrs = subjectBlock.match(/<id\b([^>]*)\/?>/i)?.[1] ?? "";
  const subjectId = subjIdAttrs.match(/\bextension=["']([^"']+)["']/i)?.[1] ?? "";
  const birthDate = subjectBlock.match(/<birthTime\b[^>]*\bvalue=["']([^"']+)["']/i)?.[1] ?? "";

  const authorBlock = xml.match(/<author\b[\s\S]*?<\/author>/i)?.[0] ?? "";
  const authorName = normalizeTagText(authorBlock, "name");

  return {
    format: "aecg",
    documentIdRoot: rootMatch?.[1] ?? "",
    documentIdExt: extMatch?.[1] ?? "",
    effectiveTime: effMatch?.[1] ?? "",
    leadCodes,
    sampleScale,
    sampleIncrement,
    digitsCount,
    subjectName,
    subjectId,
    birthDate,
    authorName,
  };
}

/**
 * Audits HL7 aECG XML for unredacted subject demographics, trial extension IDs, timestamps, author & facility PHI.
 */
export function scanAecg(
  input: Uint8Array | string,
  profile: DicomProfile = "basic",
): AecgScanResult {
  const xml = toText(input);
  const header = inspectAecg(xml);
  const findings: AecgPhiFinding[] = [];

  if (header.documentIdRoot && !isSafePlaceholder(header.documentIdRoot)) {
    findings.push({
      field: "AnnotatedECG/id/@root",
      severity: "high",
      action: "uid-remapped",
      maskedValue: maskPreview(header.documentIdRoot),
      detail: "Traceable OID root in HL7 aECG document identifier",
    });
  }
  if (header.documentIdExt && !isSafePlaceholder(header.documentIdExt)) {
    findings.push({
      field: "AnnotatedECG/id/@extension",
      severity: "high",
      action: "redacted",
      maskedValue: maskPreview(header.documentIdExt),
      detail: "Institution-specific aECG document extension ID",
    });
  }
  if (header.subjectName && !isSafePlaceholder(header.subjectName)) {
    findings.push({
      field: "subjectDemographicPerson/name",
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.subjectName),
      detail: "Patient name inside HL7 aECG subjectDemographicPerson",
    });
  }
  if (header.subjectId && !isSafePlaceholder(header.subjectId)) {
    findings.push({
      field: "trialSubject/id/@extension",
      severity: "critical",
      action: "redacted",
      maskedValue: maskPreview(header.subjectId),
      detail: "Trial subject MRN/ID inside HL7 aECG",
    });
  }
  if (header.birthDate && !isSafePlaceholder(header.birthDate)) {
    findings.push({
      field: "subjectDemographicPerson/birthTime",
      severity: "critical",
      action: "date-shifted",
      maskedValue: maskPreview(header.birthDate),
      detail: "Patient birth date inside HL7 aECG",
    });
  }
  if (header.effectiveTime && !isSafePlaceholder(header.effectiveTime)) {
    findings.push({
      field: "effectiveTime",
      severity: "high",
      action: "date-shifted",
      maskedValue: maskPreview(header.effectiveTime),
      detail: "Clinical ECG acquisition timestamp",
    });
  }
  if (header.authorName && !isSafePlaceholder(header.authorName)) {
    findings.push({
      field: "author/assignedPerson/name",
      severity: "high",
      action: "redacted",
      maskedValue: maskPreview(header.authorName),
      detail: "Attending technician/physician name in HL7 aECG author",
    });
  }
  const custBlock = xml.match(
    /<(?:custodian|representedOrganization)\b[\s\S]*?<name\b[^>]*>([\s\S]*?)<\/name>/i,
  );
  if (
    profile !== "retain-device" &&
    custBlock?.[1] &&
    !isSafePlaceholder(custBlock[1].replace(/<[^>]+>/g, ""))
  ) {
    findings.push({
      field: "custodian/representedOrganization/name",
      severity: "medium",
      action: "redacted",
      maskedValue: maskPreview(custBlock[1].replace(/<[^>]+>/g, "")),
      detail: "Clinical organization name in HL7 aECG custodian",
    });
  }

  const pseudo = findings.map((f, idx) => ({
    tag: `0000${String(idx).padStart(4, "0")}`,
    name: f.field,
    vr: "LO",
    severity: f.severity,
    action: f.action,
    maskedValue: f.maskedValue,
    reason: f.detail,
  }));
  const { score, grade } = computeScanScore(pseudo);

  return {
    header,
    score,
    grade,
    compliant: findings.length === 0,
    findings,
  };
}

/**
 * De-identifies HL7 v3 Annotated ECG XML while preserving <digits> waveforms, <scale>, <increment>, <origin>, and MDC_ECG_LEAD codes.
 */
export function deidentifyAecg(
  input: Uint8Array | string,
  options: AecgDeidentifyOptions = {},
): AecgDeidentifyResult {
  const xml = toText(input);
  const profile: DicomProfile = options.profile ?? "basic";
  const secret = options.secret ?? "dicomguard-aecg-secret";
  const before = scanAecg(xml, profile);

  const vault: UidVaultData = options.vault
    ? { ...options.vault, uidMap: { ...options.vault.uidMap } }
    : createEmptyVault(profile);
  const subjectKey = before.header.subjectId || before.header.documentIdExt || "aecg-subject";
  const shiftDays = deriveDicomShiftDays(subjectKey, secret);

  let remappedUids = 0;
  let redactedKeys = 0;
  let out = xml;

  // Remap OID root="..." outside HL7/MDC codeSystem OIDs (2.16.840.1.113883.6.* / 1.2.840.*) inside <id ...> tags.
  out = out.replace(/<id\b([^>]*)\/?>/gi, (full, attrs: string) => {
    let nextAttrs = attrs;
    nextAttrs = nextAttrs.replace(/\broot=["']([^"']+)["']/i, (m, val: string) => {
      if (isSafePlaceholder(val)) return m;
      const mapped = vault.uidMap[val] ?? deriveDicomUid(val, secret);
      vault.uidMap[val] = mapped;
      remappedUids += 1;
      return `root="${mapped}"`;
    });
    nextAttrs = nextAttrs.replace(/\bextension=["']([^"']+)["']/i, (m, val: string) => {
      if (isSafePlaceholder(val)) return m;
      redactedKeys += 1;
      return 'extension="SUBJ-REDACTED"';
    });
    return full.endsWith("/>") ? `<id${nextAttrs}/>` : `<id${nextAttrs}>`;
  });

  // Scrub subjectDemographicPerson & trialSubject name/birthTime.
  out = out.replace(/<subject\b[\s\S]*?<\/subject>/gi, (block) => {
    let b = block.replace(/<name\b[^>]*>[\s\S]*?<\/name>/gi, (nameTag) => {
      const inner = nameTag.replace(/<[^>]+>/g, "").trim();
      if (!inner || isSafePlaceholder(inner)) return nameTag;
      redactedKeys += 1;
      return "<name>ANONYMOUS</name>";
    });
    b = b.replace(
      /<birthTime\b([^>]*)\bvalue=["']([^"']+)["']/gi,
      (m, pre: string, val: string) => {
        if (isSafePlaceholder(val)) return m;
        redactedKeys += 1;
        return `<birthTime${pre}value="19000101"`;
      },
    );
    return b;
  });

  // Scrub author person name.
  out = out.replace(/<author\b[\s\S]*?<\/author>/gi, (block) =>
    block.replace(/<name\b[^>]*>[\s\S]*?<\/name>/gi, (nameTag) => {
      const inner = nameTag.replace(/<[^>]+>/g, "").trim();
      if (!inner || isSafePlaceholder(inner)) return nameTag;
      redactedKeys += 1;
      return "<name>[REDACTED]</name>";
    }),
  );

  // Scrub custodian/representedOrganization name unless retain-device profile.
  if (profile !== "retain-device") {
    out = out.replace(/<representedOrganization\b[\s\S]*?<\/representedOrganization>/gi, (block) =>
      block.replace(/<name\b[^>]*>[\s\S]*?<\/name>/gi, (nameTag) => {
        const inner = nameTag.replace(/<[^>]+>/g, "").trim();
        if (!inner || isSafePlaceholder(inner)) return nameTag;
        redactedKeys += 1;
        return "<name>[REDACTED]</name>";
      }),
    );
  }

  // Shift or scrub effectiveTime attributes/elements outside waveform relativeTimeRange.
  out = out.replace(
    /<effectiveTime\b[^>]*>[\s\S]*?<\/effectiveTime>|<effectiveTime\b[^>]*\bvalue=["'][^"']+["'][^>]*\/?>/gi,
    (block) =>
      block.replace(/\bvalue=["'](\d{8})(\d*)["']/g, (m, yyyymmdd: string, rest: string) => {
        if (isSafePlaceholder(yyyymmdd)) return m;
        redactedKeys += 1;
        const nextDate =
          profile === "retain-dates-shifted" ? shiftDicomDate(yyyymmdd, shiftDays) : "19000101";
        return `value="${nextDate}${rest ? "000000" : ""}"`;
      }),
  );

  const outputBytes = utf8Encoder.encode(out);
  const after = scanAecg(outputBytes, profile);
  const signedVault = signUidVault(vault, secret);

  const waveformPreserved =
    before.header.digitsCount === after.header.digitsCount &&
    before.header.sampleScale === after.header.sampleScale &&
    before.header.sampleIncrement === after.header.sampleIncrement &&
    JSON.stringify(before.header.leadCodes) === JSON.stringify(after.header.leadCodes);

  return {
    outputText: out,
    outputBytes,
    fileSize: outputBytes.byteLength,
    scoreBefore: before.score,
    scoreAfter: after.score,
    gradeAfter: after.grade,
    remappedUids,
    redactedKeys,
    waveformPreserved,
    findings: before.findings,
    vault: signedVault,
  };
}

export function buildSampleAecgText(): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<AnnotatedECG xmlns="urn:hl7-org:v3" type="Observation">',
    '  <id root="2.16.840.1.113883.3.9999.1" extension="AECG-STUDY-2025-193402"/>',
    "  <effectiveTime>",
    '    <low value="20250314091500"/>',
    '    <high value="20250314091510"/>',
    "  </effectiveTime>",
    "  <subject>",
    "    <trialSubject>",
    '      <id root="2.16.840.1.113883.3.9999.2" extension="TRIAL-MRN-193402"/>',
    "      <subjectDemographicPerson>",
    "        <name><given>Elena</given><family>Vance</family></name>",
    '        <birthTime value="19340512"/>',
    "      </subjectDemographicPerson>",
    "    </trialSubject>",
    "  </subject>",
    "  <author>",
    "    <assignedEntity>",
    '      <id root="2.16.840.1.113883.4.6" extension="TECH-7741"/>',
    "      <assignedPerson><name>Dr. Marcus Bell</name></assignedPerson>",
    "      <representedOrganization><name>Nordic Cardiac Telemetry Core</name></representedOrganization>",
    "    </assignedEntity>",
    "  </author>",
    "  <component>",
    "    <series>",
    "      <component>",
    "        <sequenceSet>",
    "          <component>",
    "            <sequence>",
    '              <code code="MDC_ECG_LEAD_I" codeSystem="2.16.840.1.113883.6.24"/>',
    '              <value type="SLIST_PQ">',
    '                <origin value="0" unit="uV"/>',
    '                <scale value="5.0" unit="uV"/>',
    "                <digits>0 12 45 98 32 -14 0</digits>",
    "              </value>",
    "            </sequence>",
    "          </component>",
    "          <component>",
    "            <sequence>",
    '              <code code="TIME_RELATIVE" codeSystem="2.16.840.1.113883.5.4"/>',
    '              <value type="GLIST_PQ">',
    '                <head value="0" unit="s"/>',
    '                <increment value="0.002" unit="s"/>',
    "              </value>",
    "            </sequence>",
    "          </component>",
    "        </sequenceSet>",
    "      </component>",
    "    </series>",
    "  </component>",
    "</AnnotatedECG>",
    "",
  ].join("\n");
}

export function buildSampleAecgBytes(): Uint8Array {
  return utf8Encoder.encode(buildSampleAecgText());
}
