import {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  assessBurnedInRisk,
  buildSampleDicomBytes,
  buildSampleSequenceDicomBytes,
  bytesToBase64,
  deidentifyDicom,
  inspectDicom,
  parseDicomPart10,
  parseSequenceItems,
  scanDicom,
  serializeSequenceItems,
  verifyUidVault,
} from "./index.js";

export {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  assessBurnedInRisk,
  buildSampleDicomBytes,
  buildSampleSequenceDicomBytes,
  bytesToBase64,
  deidentifyDicom,
  inspectDicom,
  parseDicomPart10,
  parseSequenceItems,
  scanDicom,
  serializeSequenceItems,
  verifyUidVault,
};

export interface BrowserDicomPreset {
  id: "ct-chest" | "ultrasound-burned";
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
];
