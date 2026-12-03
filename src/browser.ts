import {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  assessBurnedInRisk,
  buildSampleAnalyze75Bytes,
  buildSampleBidsSidecarJson,
  buildSampleBrainVisionBytes,
  buildSampleBrainVisionText,
  buildSampleDicomBytes,
  buildSampleDicomDirBytes,
  buildSampleEdfBytes,
  buildSampleGifti,
  buildSampleMetaImageBytes,
  buildSampleMghBytes,
  buildSampleNifti1Bytes,
  buildSampleNrrdBytes,
  buildSampleOmeXmlBytes,
  buildSampleOmeXmlText,
  buildSampleSequenceDicomBytes,
  buildSampleSvsBytes,
  buildSampleWfdbBytes,
  buildSampleWfdbText,
  bytesToBase64,
  deidentifyAnalyze75,
  deidentifyBidsSidecar,
  deidentifyBrainVision,
  deidentifyDicom,
  deidentifyDicomDir,
  deidentifyDicomWebJson,
  deidentifyEdf,
  deidentifyGifti,
  deidentifyMetaImage,
  deidentifyMgh,
  deidentifyNifti1,
  deidentifyNrrd,
  deidentifyOmeXml,
  deidentifySvsTiff,
  deidentifyWfdb,
  inspectAnalyze75,
  inspectBidsSidecar,
  inspectBrainVision,
  inspectDicom,
  inspectDicomDir,
  inspectEdf,
  inspectGifti,
  inspectMetaImage,
  inspectMgh,
  inspectNifti1,
  inspectNrrd,
  inspectOmeXml,
  inspectSvsTiff,
  inspectWfdb,
  isAnalyze75Bytes,
  isBidsSidecarJson,
  isBrainVisionBytes,
  isBrainVisionText,
  isDicomDirBytes,
  isDicomWebJson,
  isEdfBytes,
  isGiftiText,
  isMetaImageBytes,
  isMghBytes,
  isNifti1Bytes,
  isNrrdBytes,
  isOmeXmlBytes,
  isOmeXmlText,
  isSvsTiffBytes,
  isWfdbBytes,
  isWfdbText,
  parseDicomPart10,
  parseSequenceItems,
  scanAnalyze75,
  scanBidsSidecar,
  scanBrainVision,
  scanDicom,
  scanDicomDir,
  scanDicomWebJson,
  scanEdf,
  scanGifti,
  scanMetaImage,
  scanMgh,
  scanNifti1,
  scanNrrd,
  scanOmeXml,
  scanSvsTiff,
  scanWfdb,
  serializeSequenceItems,
  toDicomWebJson,
  verifyUidVault,
} from "./index.js";

export {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  assessBurnedInRisk,
  buildSampleAnalyze75Bytes,
  buildSampleBidsSidecarJson,
  buildSampleBrainVisionBytes,
  buildSampleBrainVisionText,
  buildSampleDicomBytes,
  buildSampleDicomDirBytes,
  buildSampleEdfBytes,
  buildSampleGifti,
  buildSampleMetaImageBytes,
  buildSampleMghBytes,
  buildSampleNifti1Bytes,
  buildSampleNrrdBytes,
  buildSampleOmeXmlBytes,
  buildSampleOmeXmlText,
  buildSampleSequenceDicomBytes,
  buildSampleSvsBytes,
  buildSampleWfdbBytes,
  buildSampleWfdbText,
  bytesToBase64,
  deidentifyAnalyze75,
  deidentifyBidsSidecar,
  deidentifyBrainVision,
  deidentifyDicom,
  deidentifyDicomDir,
  deidentifyDicomWebJson,
  deidentifyEdf,
  deidentifyGifti,
  deidentifyMetaImage,
  deidentifyMgh,
  deidentifyNifti1,
  deidentifyNrrd,
  deidentifyOmeXml,
  deidentifySvsTiff,
  deidentifyWfdb,
  inspectAnalyze75,
  inspectBidsSidecar,
  inspectBrainVision,
  inspectDicom,
  inspectDicomDir,
  inspectEdf,
  inspectGifti,
  inspectMetaImage,
  inspectMgh,
  inspectNifti1,
  inspectNrrd,
  inspectOmeXml,
  inspectSvsTiff,
  inspectWfdb,
  isAnalyze75Bytes,
  isBidsSidecarJson,
  isBrainVisionBytes,
  isBrainVisionText,
  isDicomDirBytes,
  isDicomWebJson,
  isEdfBytes,
  isGiftiText,
  isMetaImageBytes,
  isMghBytes,
  isNifti1Bytes,
  isNrrdBytes,
  isOmeXmlBytes,
  isOmeXmlText,
  isSvsTiffBytes,
  isWfdbBytes,
  isWfdbText,
  parseDicomPart10,
  parseSequenceItems,
  scanAnalyze75,
  scanBidsSidecar,
  scanBrainVision,
  scanDicom,
  scanDicomDir,
  scanDicomWebJson,
  scanEdf,
  scanGifti,
  scanMetaImage,
  scanMgh,
  scanNifti1,
  scanNrrd,
  scanOmeXml,
  scanSvsTiff,
  scanWfdb,
  serializeSequenceItems,
  toDicomWebJson,
  verifyUidVault,
};

export interface BrowserDicomPreset {
  id:
    | "ct-chest"
    | "ultrasound-burned"
    | "sr-report"
    | "nifti-brain"
    | "nrrd-slicer"
    | "mha-elastix"
    | "mgh-freesurfer"
    | "gifti-surface"
    | "edf-eeg"
    | "svs-pathology"
    | "dicomdir"
    | "brainvision"
    | "wfdb"
    | "omexml"
    | "analyze";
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
  {
    id: "nrrd-slicer",
    label: "3D Slicer Volume (.nrrd)",
    description:
      "Synthetic NRRD0004 volume with # comment, DICOM.Patient*/UIDs, TumorCore label & INT16 voxels.",
  },
  {
    id: "mha-elastix",
    label: "ITK / Elastix MetaImage (.mha)",
    description:
      "Synthetic 3D CT MetaImage volume with TransformMatrix, Offset, ElementSpacing, PHI tags & INT16 voxels.",
  },
  {
    id: "mgh-freesurfer",
    label: "FreeSurfer Volume (.mgh)",
    description:
      "Synthetic 3D MRI FreeSurfer .mgh volume with RAS cosines, TR/TE/TI/FOV floats, provenance tags & INT16 voxels.",
  },
  {
    id: "gifti-surface",
    label: "Cortical Surface GIfTI (.gii)",
    description:
      "Synthetic GIfTI 1.0 cortical pial surface XML with PHI comments, SubjectID/UserName/UIDs, TransformMatrix & mesh Data.",
  },
  {
    id: "edf-eeg",
    label: "Clinical EEG / PSG EDF+ (.edf)",
    description:
      "Synthetic 2-channel EDF+C clinical EEG/ECG binary with unmasked patient/recording ASCII headers & INT16 waveform records.",
  },
  {
    id: "svs-pathology",
    label: "Aperio SVS Pathology Slide (.svs)",
    description:
      "Synthetic Aperio SVS whole-slide TIFF with specimen ID, pathologist Artist, GPS/EXIF pointers & bit-exact pixel strip payload.",
  },
  {
    id: "dicomdir",
    label: "DICOMDIR Media Directory",
    description:
      "Synthetic DICOMDIR (0004,1220) Media Storage Directory with PATIENT/STUDY/SERIES/IMAGE records & ReferencedFileID pointers.",
  },
  {
    id: "brainvision",
    label: "BrainVision EEG (.vhdr / .vmrk)",
    description:
      "Synthetic BIDS-EEG BrainVision .vhdr header & .vmrk marker fixture with 4 EEG channels, [Comment] PHI & New Segment timestamps.",
  },
  {
    id: "wfdb",
    label: "PhysioNet WFDB (.hea)",
    description:
      "Synthetic PhysioNet/MIT-BIH WFDB .hea waveform header with 4 signals (MLII, V5, ABP, PLETH), base_date & clinical # comments.",
  },
  {
    id: "omexml",
    label: "OME-XML Microscopy (.ome.xml)",
    description:
      "Synthetic Open Microscopy Environment OME-XML with Experimenter PII, AcquisitionDate, clinical Description & XYZCT Pixels geometry.",
  },
  {
    id: "analyze",
    label: "Analyze 7.5 MRI (.hdr)",
    description:
      "Synthetic 348-byte Analyze 7.5 neuroimaging header with patient_id/exp_date/descrip/scannum PHI, dim[]/pixdim[] geometry & trailing voxel payload.",
  },
];
