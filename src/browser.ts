import {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  assessBurnedInRisk,
  buildSampleDicomBytes,
  buildSampleNifti1Bytes,
  buildSampleSequenceDicomBytes,
  bytesToBase64,
  deidentifyDicom,
  deidentifyDicomWebJson,
  deidentifyNifti1,
  inspectDicom,
  inspectNifti1,
  isDicomWebJson,
  isNifti1Bytes,
  parseDicomPart10,
  parseSequenceItems,
  scanDicom,
  scanDicomWebJson,
  scanNifti1,
  serializeSequenceItems,
  toDicomWebJson,
  verifyUidVault,
} from "./index.js";

export {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  assessBurnedInRisk,
  buildSampleDicomBytes,
  buildSampleNifti1Bytes,
  buildSampleSequenceDicomBytes,
  bytesToBase64,
  deidentifyDicom,
  deidentifyDicomWebJson,
  deidentifyNifti1,
  inspectDicom,
  inspectNifti1,
  isDicomWebJson,
  isNifti1Bytes,
  parseDicomPart10,
  parseSequenceItems,
  scanDicom,
  scanDicomWebJson,
  scanNifti1,
  serializeSequenceItems,
  toDicomWebJson,
  verifyUidVault,
};

export interface BrowserDicomPreset {
  id: "ct-chest" | "ultrasound-burned" | "sr-report" | "nifti-brain";
  label: string;
  description: string;
}

export const BROWSER_PRESETS: readonly BrowserDicomPreset[] = [
  {
    id: "ct-chest",
    label: "Sample CT Chest (.dcm)",
    description:
      "Synthetic CT Part 10 buffer with PatientName, MRN, DOB, UIDs, private tag & 16x16 pixels.",
  },
  {
    id: "ultrasound-burned",
    label: "High-Risk Ultrasound (.dcm)",
    description:
      "Synthetic US Secondary Capture with BurnedInAnnotation=YES & patient identifiers.",
  },
  {
    id: "sr-report",
    label: "Structured Report SR (.dcm)",
    description:
      "Synthetic DICOM SR (`0040,A730`) with PersonName, VerifyingObserver, & narrative TextValue PHI.",
  },
  {
    id: "nifti-brain",
    label: "Brain MRI NIfTI-1 (.nii)",
    description:
      "Synthetic 3D brain MRI NIfTI-1 binary with descrip/db_name/extension PHI & INT16 voxel payload.",
  },
];
