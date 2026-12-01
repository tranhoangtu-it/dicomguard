import type { DicomTagRule, PhiTagAction, Severity } from "./types.js";

export function formatTagHex(group: number, element: number): string {
  const g = group.toString(16).toUpperCase().padStart(4, "0");
  const e = element.toString(16).toUpperCase().padStart(4, "0");
  return `${g},${e}`;
}

export function isPrivateGroup(group: number): boolean {
  return group > 0x0008 && group < 0xfffe && group % 2 === 1;
}

function rule(
  tag: string,
  vr: string,
  name: string,
  action: PhiTagAction,
  severity: Severity,
  regulationRef = "DICOM PS3.15 Table E.1-1 / HIPAA §164.514",
  description = `${name} confidentiality attribute`,
): DicomTagRule {
  const [gHex = "0000", eHex = "0000"] = tag.split(",");
  return {
    tag: tag.toUpperCase(),
    group: Number.parseInt(gHex, 16),
    element: Number.parseInt(eHex, 16),
    vr,
    name,
    action,
    severity,
    regulationRef,
    description,
  };
}

/**
 * NEMA PS3.15 Table E.1-1 Basic Application Level Confidentiality Profile tag catalog (55+ tags).
 */
export const DICOM_CONFIDENTIALITY_RULES: readonly DicomTagRule[] = [
  rule(
    "0002,0003",
    "UI",
    "MediaStorageSOPInstanceUID",
    "U",
    "medium",
    "DICOM PS3.15 UID Synchronization",
  ),
  rule("0008,0014", "UI", "InstanceCreatorUID", "U", "low"),
  rule("0008,0018", "UI", "SOPInstanceUID", "U", "high", "DICOM PS3.15 Basic Profile UID"),
  rule("0008,0020", "DA", "StudyDate", "Z", "medium", "45 CFR §164.514(b)(2)(i)(C) Date"),
  rule("0008,0021", "DA", "SeriesDate", "X", "medium", "45 CFR §164.514(b)(2)(i)(C) Date"),
  rule("0008,0022", "DA", "AcquisitionDate", "X", "medium", "45 CFR §164.514(b)(2)(i)(C) Date"),
  rule("0008,0023", "DA", "ContentDate", "Z", "medium", "45 CFR §164.514(b)(2)(i)(C) Date"),
  rule("0008,0024", "DA", "OverlayDate", "X", "low"),
  rule("0008,002A", "DT", "AcquisitionDateTime", "X", "medium"),
  rule("0008,0030", "TM", "StudyTime", "Z", "low"),
  rule("0008,0031", "TM", "SeriesTime", "X", "low"),
  rule("0008,0032", "TM", "AcquisitionTime", "X", "low"),
  rule("0008,0033", "TM", "ContentTime", "Z", "low"),
  rule(
    "0008,0050",
    "SH",
    "AccessionNumber",
    "Z",
    "high",
    "HIPAA Medical Record / Accession Identifier",
  ),
  rule("0008,0080", "LO", "InstitutionName", "X", "high", "DICOM PS3.15 Facility Identifier"),
  rule("0008,0081", "ST", "InstitutionAddress", "X", "high", "HIPAA Geographic Subdivision"),
  rule("0008,0082", "SQ", "InstitutionCodeSequence", "X", "medium"),
  rule(
    "0008,0090",
    "PN",
    "ReferringPhysicianName",
    "Z",
    "high",
    "DICOM PS3.15 Practitioner Identity",
  ),
  rule("0008,0092", "ST", "ReferringPhysicianAddress", "X", "medium"),
  rule("0008,0094", "SH", "ReferringPhysicianTelephoneNumbers", "X", "medium"),
  rule("0008,0096", "SQ", "ReferringPhysicianIdentificationSequence", "X", "medium"),
  rule("0008,1010", "SH", "StationName", "X", "medium", "HIPAA Device / Workstation Identifier"),
  rule("0008,1030", "LO", "StudyDescription", "X", "low"),
  rule("0008,103E", "LO", "SeriesDescription", "X", "low"),
  rule("0008,1040", "LO", "InstitutionalDepartmentName", "X", "low"),
  rule("0008,1048", "PN", "PhysiciansOfRecord", "X", "medium"),
  rule("0008,1050", "PN", "PerformingPhysicianName", "X", "high"),
  rule("0008,1060", "PN", "NameOfPhysiciansReadingStudy", "X", "medium"),
  rule("0008,1070", "PN", "OperatorsName", "X", "medium"),
  rule("0008,1155", "UI", "ReferencedSOPInstanceUID", "U", "low"),
  rule("0008,2111", "ST", "DerivationDescription", "X", "low"),
  rule("0010,0010", "PN", "PatientName", "D", "critical", "HIPAA §164.514(b)(2)(i)(A) Name"),
  rule(
    "0010,0020",
    "LO",
    "PatientID",
    "Z",
    "critical",
    "HIPAA §164.514(b)(2)(i)(H) Medical Record ID",
  ),
  rule("0010,0021", "LO", "IssuerOfPatientID", "X", "medium"),
  rule("0010,0030", "DA", "PatientBirthDate", "Z", "critical", "HIPAA §164.514(b)(2)(i)(C) DOB"),
  rule("0010,0032", "TM", "PatientBirthTime", "X", "medium"),
  rule("0010,0040", "CS", "PatientSex", "Z", "low"),
  rule("0010,0050", "SQ", "PatientInsurancePlanCodeSequence", "X", "high"),
  rule("0010,1000", "LO", "OtherPatientIDs", "X", "critical"),
  rule("0010,1001", "PN", "OtherPatientNames", "X", "critical"),
  rule("0010,1005", "PN", "PatientBirthName", "X", "critical"),
  rule("0010,1010", "AS", "PatientAge", "X", "medium", "HIPAA Safe Harbor Age > 89"),
  rule("0010,1040", "LO", "PatientAddress", "X", "critical", "HIPAA §164.514(b)(2)(i)(B) Address"),
  rule("0010,1060", "PN", "PatientMotherBirthName", "X", "critical"),
  rule("0010,1090", "LO", "MedicalRecordLocator", "X", "high"),
  rule("0010,2150", "LO", "CountryOfResidence", "X", "low"),
  rule("0010,2152", "LO", "RegionOfResidence", "X", "low"),
  rule(
    "0010,2154",
    "SH",
    "PatientTelephoneNumbers",
    "X",
    "critical",
    "HIPAA §164.514(b)(2)(i)(D) Phone",
  ),
  rule("0010,2160", "SH", "EthnicGroup", "X", "low"),
  rule("0010,2180", "SH", "Occupation", "X", "low"),
  rule("0010,21B0", "LT", "AdditionalPatientHistory", "X", "high"),
  rule("0010,4000", "LT", "PatientComments", "X", "high"),
  rule(
    "0018,1000",
    "LO",
    "DeviceSerialNumber",
    "X",
    "high",
    "HIPAA §164.514(b)(2)(i)(N) Device Serial",
  ),
  rule("0018,1030", "LO", "ProtocolName", "X", "low"),
  rule("0020,000D", "UI", "StudyInstanceUID", "U", "critical", "DICOM PS3.15 Study Instance UID"),
  rule("0020,000E", "UI", "SeriesInstanceUID", "U", "high", "DICOM PS3.15 Series Instance UID"),
  rule("0020,0010", "SH", "StudyID", "Z", "medium"),
  rule("0020,0052", "UI", "FrameOfReferenceUID", "U", "medium"),
  rule("0020,4000", "LT", "ImageComments", "X", "medium"),
  rule("0032,1032", "PN", "RequestingPhysician", "X", "high"),
  rule("0032,1060", "LO", "RequestedProcedureDescription", "X", "low"),
  rule("0032,4000", "LT", "StudyComments", "X", "high", "HIPAA Study Narrative Comments"),
  rule("0038,0010", "LO", "AdmissionID", "X", "high"),
  rule("0040,0244", "DA", "PerformedProcedureStepStartDate", "X", "medium"),
  rule("0040,0275", "SQ", "RequestAttributesSequence", "X", "medium"),
  rule("0040,A027", "LO", "VerifyingOrganization", "D", "medium", "DICOM PS3.15 SR Facility"),
  rule("0040,A075", "PN", "VerifyingObserverName", "D", "high", "DICOM PS3.15 SR Clinician"),
  rule("0040,A120", "DT", "DateTime", "D", "high", "DICOM PS3.15 SR Observation DateTime"),
  rule("0040,A121", "DA", "Date", "Z", "high", "DICOM PS3.15 SR Observation Date"),
  rule("0040,A123", "PN", "PersonName", "D", "critical", "DICOM PS3.15 SR Subject Name"),
  rule("0040,A124", "UI", "UID", "U", "high", "DICOM PS3.15 SR Referenced UID"),
  rule("3006,0024", "UI", "ReferencedFrameOfReferenceUID", "U", "medium"),
  rule("3006,00C2", "UI", "RelatedFrameOfReferenceUID", "U", "medium"),
];

export const DICOM_RULE_BY_TAG = new Map<string, DicomTagRule>(
  DICOM_CONFIDENTIALITY_RULES.map((r) => [r.tag, r]),
);

export const STANDARD_TAG_NAMES = new Map<string, string>([
  ["0002,0000", "FileMetaInformationGroupLength"],
  ["0002,0001", "FileMetaInformationVersion"],
  ["0002,0002", "MediaStorageSOPClassUID"],
  ["0002,0010", "TransferSyntaxUID"],
  ["0002,0012", "ImplementationClassUID"],
  ["0008,0005", "SpecificCharacterSet"],
  ["0008,0008", "ImageType"],
  ["0008,0016", "SOPClassUID"],
  ["0008,0060", "Modality"],
  ["0008,0100", "CodeValue"],
  ["0008,0102", "CodingSchemeDesignator"],
  ["0008,0104", "CodeMeaning"],
  ["0012,0062", "PatientIdentityRemoved"],
  ["0012,0063", "DeidentificationMethod"],
  ["0018,6011", "SequenceOfUltrasoundRegions"],
  ["0028,0002", "SamplesPerPixel"],
  ["0028,0004", "PhotometricInterpretation"],
  ["0028,0010", "Rows"],
  ["0028,0011", "Columns"],
  ["0028,0100", "BitsAllocated"],
  ["0028,0101", "BitsStored"],
  ["0028,0102", "HighBit"],
  ["0028,0103", "PixelRepresentation"],
  ["0028,0301", "BurnedInAnnotation"],
  ["0040,A043", "ConceptNameCodeSequence"],
  ["0040,A160", "TextValue"],
  ["0040,A730", "ContentSequence"],
  ["7FE0,0010", "PixelData"],
]);

export function lookupTagName(tag: string, group: number): string {
  const r = DICOM_RULE_BY_TAG.get(tag);
  if (r) return r.name;
  const known = STANDARD_TAG_NAMES.get(tag);
  if (known) return known;
  return isPrivateGroup(group) ? "PrivateAttribute" : "DicomAttribute";
}
