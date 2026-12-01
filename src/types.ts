export type DicomProfile = "basic" | "retain-dates-shifted" | "retain-device";

export type PhiTagAction = "D" | "Z" | "X" | "U" | "K";

export type Severity = "critical" | "high" | "medium" | "low";

export const TRANSFER_SYNTAX = {
  IMPLICIT_VR_LE: "1.2.840.10008.1.2",
  EXPLICIT_VR_LE: "1.2.840.10008.1.2.1",
  EXPLICIT_VR_BE: "1.2.840.10008.1.2.2",
} as const;

export interface DicomTagRule {
  tag: string;
  group: number;
  element: number;
  vr: string;
  name: string;
  action: PhiTagAction;
  severity: Severity;
  regulationRef: string;
  description: string;
}

export interface DicomElement {
  group: number;
  element: number;
  tag: string;
  vr: string;
  explicitVr: boolean;
  rawValue: Uint8Array;
  undefinedLength?: boolean;
  isPrivate?: boolean;
}

export interface ParsedDicom {
  preamble: Uint8Array;
  transferSyntaxUid: string;
  elements: DicomElement[];
  byteLength: number;
}

export interface BurnedInRiskSignal {
  code: string;
  severity: Severity;
  detail: string;
}

export interface BurnedInRiskReport {
  riskLevel: "none" | "low" | "moderate" | "high";
  modality: string;
  burnedInAnnotation: string;
  signals: BurnedInRiskSignal[];
}

export interface DicomPhiFinding {
  tag: string;
  tagName: string;
  vr: string;
  severity: Severity;
  action: PhiTagAction;
  maskedValue: string;
  proposedReplacement: string;
  regulationRef: string;
  isPrivate: boolean;
  sequencePath?: string;
}

export interface DicomInspectElement {
  tag: string;
  vr: string;
  name: string;
  length: number;
  isPrivate: boolean;
  isPixelData: boolean;
  preview: string;
}

export interface DicomInspectResult {
  transferSyntaxUid: string;
  fileSize: number;
  elementCount: number;
  privateTagCount: number;
  pixelDataBytes: number;
  pixelDataSha256: string;
  patientIdentityRemoved: boolean;
  burnedInRisk: BurnedInRiskReport;
  elements: DicomInspectElement[];
}

export interface DicomFileScanResult {
  file: string;
  modality: string;
  patientIdentityRemoved: boolean;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  findings: DicomPhiFinding[];
  burnedInRisk: BurnedInRiskReport;
  pixelDataSha256: string;
}

export interface MultiDicomScanReport {
  version: string;
  scannedAt: string;
  profile: DicomProfile;
  filesScanned: number;
  totalFindings: number;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  bySeverity: Record<Severity, number>;
  files: DicomFileScanResult[];
}

export interface UidVaultData {
  version: 1;
  profile: DicomProfile;
  createdAt: string;
  uidMap: Record<string, string>;
  dateShifts: Record<string, number>;
  hmac?: string;
}

export interface DicomDeidentifyOptions {
  profile?: DicomProfile;
  keepPrivate?: boolean;
  secret?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
  vault?: UidVaultData;
}

export interface DicomDeidentifyResult {
  profile: DicomProfile;
  bytes: Uint8Array;
  changed: boolean;
  removedTags: number;
  modifiedTags: number;
  remappedUids: number;
  pixelDataBytesBefore: number;
  pixelDataBytesAfter: number;
  pixelDataSha256Before: string;
  pixelDataSha256After: string;
  pixelDataIntact: boolean;
  burnedInRisk: BurnedInRiskReport;
  findings: DicomPhiFinding[];
  vault: UidVaultData;
}

export interface DicomSeriesSliceInput {
  name: string;
  bytes: Uint8Array;
}

export interface DicomSeriesSliceResult extends DicomDeidentifyResult {
  name: string;
}

export interface DicomSeriesDeidentifyResult {
  profile: DicomProfile;
  sliceCount: number;
  allPixelDataIntact: boolean;
  totalRemovedTags: number;
  totalModifiedTags: number;
  totalRemappedUids: number;
  slices: DicomSeriesSliceResult[];
  vault: UidVaultData;
}
