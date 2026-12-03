import { deidentifyAecg, scanAecg } from "./aecg.js";
import { deidentifyAfniHead, scanAfniHead } from "./afni.js";
import { deidentifyAnalyze75, scanAnalyze75 } from "./analyze.js";
import { deidentifyBidsSidecar, scanBidsSidecar } from "./bids.js";
import { deidentifyBrainVision, scanBrainVision } from "./brainvision.js";
import { deidentifyBruker, scanBruker } from "./bruker.js";
import { assessBurnedInRisk } from "./burned-in.js";
import { base64ToBytes, bytesToBase64 } from "./crypto-lite.js";
import { deidentifyDicom, inspectDicom, scanDicom } from "./deidentify.js";
import { parseDicomPart10 } from "./dicom-binary.js";
import { deidentifyDicomDir, scanDicomDir } from "./dicomdir.js";
import { deidentifyDicomWebJson, scanDicomWebJson } from "./dicomweb.js";
import { DICOM_CONFIDENTIALITY_RULES } from "./dictionary.js";
import { deidentifyEdf, scanEdf } from "./edf.js";
import { deidentifyFdf, scanFdf } from "./fdf.js";
import { deidentifyGifti, scanGifti } from "./gifti.js";
import { deidentifyInterfile, scanInterfile } from "./interfile.js";
import { deidentifyIshne, scanIshne } from "./ishne.js";
import { deidentifyMgh, scanMgh } from "./mgh.js";
import { deidentifyMetaImage, scanMetaImage } from "./mhd.js";
import { deidentifyMrtrix, scanMrtrix } from "./mrtrix.js";
import { deidentifyNifti1, scanNifti1 } from "./nifti.js";
import { deidentifyNrrd, scanNrrd } from "./nrrd.js";
import { deidentifyObjBytes, scanObjBytes } from "./obj.js";
import { deidentifyOmeXml, scanOmeXml } from "./omexml.js";
import { deidentifyParRec, scanParRec } from "./parrec.js";
import { deidentifyPly, scanPly } from "./ply.js";
import { deidentifyRda, scanRda } from "./rda.js";
import { deidentifyStl, scanStl } from "./stl.js";
import { deidentifySvsTiff, scanSvsTiff } from "./svs.js";
import { deidentifyTck, scanTck } from "./tck.js";
import { deidentifyTrkBytes, scanTrkBytes } from "./trk.js";
import type { DicomProfile } from "./types.js";
import { deidentifyVtk, scanVtk } from "./vtk.js";
import { deidentifyWfdb, scanWfdb } from "./wfdb.js";

export const MCP_SERVER_VERSION = "0.34.0";

export interface JsonRpcRequest {
  jsonrpc: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

const MCP_TOOLS = [
  {
    name: "dicomguard_inspect",
    description:
      "Inspect a Base64-encoded binary DICOM Part 10 file for Transfer Syntax, tags, private attributes, burned-in pixel risk, and PixelData SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .dcm payload" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_scan",
    description:
      "Audit a Base64-encoded DICOM (.dcm) payload for unredacted NEMA PS3.15 PHI tags and odd-group private tags.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .dcm payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        keepPrivate: { type: "boolean" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_deidentify_base64",
    description:
      "Anonymize a Base64-encoded DICOM (.dcm) file per NEMA PS3.15 with deterministic 2.25.* UID mapping, signed UidVault, and byte-exact PixelData preservation.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .dcm payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string" },
        keepPrivate: { type: "boolean" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_burned_in_risk",
    description:
      "Evaluate pixel burned-in PHI risk for a Base64-encoded DICOM file from Modality, ImageType, OverlayData, and BurnedInAnnotation.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .dcm payload" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_list_tags",
    description:
      "List built-in NEMA PS3.15 Table E.1-1 confidentiality tag rules supported by dicomguard.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "dicomguard_dicomweb",
    description:
      "Scan or de-identify a DICOMweb PS3.18 JSON dataset (QIDO-RS / WADO-RS) per NEMA PS3.15 while keeping PixelData BulkDataURI intact.",
    inputSchema: {
      type: "object",
      properties: {
        json: {
          type: "string",
          description: "DICOMweb PS3.18 JSON string (single dataset object or QIDO-RS array)",
        },
        profile: {
          type: "string",
          enum: ["basic", "retain-dates-shifted", "retain-device"],
          description: "NEMA PS3.15 confidentiality profile (default: basic)",
        },
        secret: { type: "string", description: "HMAC key for deterministic 2.25.* UIDs" },
        keepPrivate: { type: "boolean", description: "Retain odd-group private attributes" },
        scanOnly: { type: "boolean", description: "Audit only without mutating attributes" },
      },
      required: ["json"],
    },
  },
  {
    name: "dicomguard_nifti",
    description:
      "Scan or de-identify a Base64-encoded binary NIfTI-1 (.nii) neuroimaging file, clearing db_name/descrip/aux_file/intent_name & header extensions while keeping 3D/4D voxel payload SHA-256 unchanged.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .nii payload" },
        scanOnly: { type: "boolean", description: "Audit only without mutating header fields" },
        clearExtensions: {
          type: "boolean",
          description: "Zero NIfTI header extension bytes in 352..vox_offset (default: true)",
        },
        replacementDescrip: {
          type: "string",
          description: "Optional replacement marker for descrip[80] (default: dicomguard-clean)",
        },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_nrrd",
    description:
      "Scan or de-identify a Base64-encoded NRRD (.nrrd/.nhdr) 3D Slicer / radiomics volume, stripping # comments, scrubbing DICOM.* keys & UIDs to 2.25.* while keeping spatial geometry & binary voxels SHA-256 identical.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .nrrd/.nhdr payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic 2.25.* UIDs" },
        scanOnly: { type: "boolean", description: "Audit only without mutating header metadata" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_mhd",
    description:
      "Scan or de-identify a Base64-encoded ITK / SimpleITK / Elastix MetaImage (.mhd/.mha) volume, stripping # comments, scrubbing patient/facility keys & UIDs to 2.25.* while preserving TransformMatrix/Offset/ElementSpacing and binary voxels SHA-256 identical.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded .mhd/.mha payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic 2.25.* UIDs" },
        scanOnly: { type: "boolean", description: "Audit only without mutating header metadata" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_bids",
    description:
      "Scan or de-identify a neuroimaging BIDS JSON sidecar (dcm2niix) per NEMA PS3.15, preserving MRI/CT acquisition physics (TR, TE, FlipAngle, MagneticFieldStrength, SliceTiming) while scrubbing PatientName/ID/DOB, institution/physician metadata, and remapping UIDs to 2.25.*.",
    inputSchema: {
      type: "object",
      properties: {
        json: { type: "string", description: "BIDS JSON sidecar string" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic 2.25.* UIDs" },
        scanOnly: { type: "boolean", description: "Audit only without mutating sidecar JSON" },
      },
      required: ["json"],
    },
  },
  {
    name: "dicomguard_mgh",
    description:
      "Scan or de-identify a Base64-encoded FreeSurfer (.mgh) uncompressed 3D/4D neuroimaging volume, zeroing non-zero header padding and stripping post-voxel command/provenance footer tags while preserving dimensions, RAS cosines, acquisition floats (TR/TE/TI/flip/FOV) & voxel SHA-256 identical.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .mgh payload" },
        scanOnly: { type: "boolean", description: "Audit only without mutating header/footer" },
        keepScanParams: {
          type: "boolean",
          description:
            "Preserve 20-byte MRI scan parameter floats TR/flip/TE/TI/FOV (default: true)",
        },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_gifti",
    description:
      "Scan or de-identify a GIfTI (.gii) cortical surface XML file, stripping PHI comments and scrubbing SubjectID/PatientName/UserName/Paths/UIDs while preserving AnatomicalStructurePrimary, GeometricType, TopologicalType, TransformMatrix, LabelTable & Data arrays bit-for-bit.",
    inputSchema: {
      type: "object",
      properties: {
        xml: { type: "string", description: "GIfTI (.gii) XML document text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic 2.25.* UIDs" },
        scanOnly: { type: "boolean", description: "Audit only without mutating GIfTI XML" },
      },
      required: ["xml"],
    },
  },
  {
    name: "dicomguard_edf",
    description:
      "Scan or de-identify a Base64-encoded European Data Format (EDF/EDF+/BDF) clinical EEG/PSG recording header while preserving channel calibrations and waveform records bit-for-bit.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .edf or .bdf payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic date shifts" },
        scanOnly: { type: "boolean", description: "Audit only without modifying EDF bytes" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_svs",
    description:
      "Scan or de-identify a Base64-encoded Digital Pathology Aperio SVS / OME-TIFF whole-slide image in-place while preserving tiled/stripped pixel records bit-for-bit.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .svs or .tif payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic date shifts" },
        scanOnly: { type: "boolean", description: "Audit only without modifying TIFF/SVS bytes" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_dicomdir",
    description:
      "Scan or de-identify a Base64-encoded binary DICOMDIR Media Storage Directory (0004,1220) per NEMA PS3.15 while keeping directory record counts and (0004,1500) ReferencedFileID media paths intact.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary DICOMDIR payload" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic 2.25.* UIDs" },
        keepPrivate: { type: "boolean", description: "Retain odd-group private vendor tags" },
        scanOnly: { type: "boolean", description: "Audit only without modifying DICOMDIR bytes" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_brainvision",
    description:
      "Scan or de-identify a BIDS-EEG BrainVision Core Data Format (.vhdr header or .vmrk marker) text payload while preserving channel calibrations and sample positions.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "BrainVision .vhdr or .vmrk UTF-8 text content" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic date shifts" },
        anonymizeFilenames: {
          type: "boolean",
          description: "Normalize DataFile/MarkerFile references to sub-anon_eeg.*",
        },
        scanOnly: { type: "boolean", description: "Audit only without modifying BrainVision text" },
      },
      required: ["text"],
    },
  },
  {
    name: "dicomguard_wfdb",
    description:
      "Scan or de-identify a PhysioNet / MIT-BIH WFDB (.hea) waveform telemetry header while preserving sampling frequency, signal gains, baselines, and lead labels.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "WFDB .hea UTF-8 text content" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic date shifts" },
        anonymizeFilenames: {
          type: "boolean",
          description: "Normalize record and signal file names to sub-anon_wfdb*",
        },
        scanOnly: { type: "boolean", description: "Audit only without modifying WFDB text" },
      },
      required: ["text"],
    },
  },
  {
    name: "dicomguard_omexml",
    description:
      "Scan or de-identify an Open Microscopy Environment OME-XML (.ome.xml) metadata payload while preserving <Pixels> dimensions, channels, and pixel types.",
    inputSchema: {
      type: "object",
      properties: {
        xml: { type: "string", description: "OME-XML UTF-8 text content" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: { type: "string", description: "HMAC key for deterministic date shifts" },
        scanOnly: { type: "boolean", description: "Audit only without modifying OME-XML" },
      },
      required: ["xml"],
    },
  },
  {
    name: "dicomguard_analyze",
    description:
      "Inspect, scan, or de-identify a Base64-encoded Analyze 7.5 (.hdr) binary neuroimaging header while preserving dimensions, pixdim spacing, originator, and trailing payload SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary .hdr payload" },
        replacementDescrip: {
          type: "string",
          description: "Optional replacement marker for hist.descrip[80]",
        },
        scanOnly: { type: "boolean", description: "Audit only without modifying Analyze header" },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_afni",
    description:
      "Inspect, scan, or de-identify an AFNI (.HEAD) 3D/4D neuroimaging header (text or Base64) while preserving spatial geometry, DELTA, ORIGIN, IJK_TO_DICOM_REAL, and BRICK_* matrices.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "AFNI .HEAD UTF-8 header text content" },
        base64: { type: "string", description: "Optional Base64-encoded AFNI .HEAD bytes" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic IDCODE remapping & date shifts",
        },
        stripHistory: { type: "boolean", description: "Scrub HISTORY_NOTE (default: true)" },
        stripNotes: { type: "boolean", description: "Scrub NOTE_NUMBER_* notes (default: true)" },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying AFNI .HEAD header",
        },
      },
    },
  },
  {
    name: "dicomguard_interfile",
    description:
      "Inspect, scan, or de-identify an Interfile 3.3 PET/SPECT nuclear medicine header (text or Base64) preserving matrix sizes, pixel scaling, isotope, radiopharmaceutical & data format.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Interfile UTF-8 header text content" },
        base64: { type: "string", description: "Optional Base64-encoded Interfile bytes" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        stripComments: { type: "boolean", description: "Strip semicolon comments (default: true)" },
        anonymizeDataFile: {
          type: "boolean",
          description: "Sanitize patient/path hints in !name of data file (default: true)",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying Interfile header",
        },
      },
    },
  },
  {
    name: "dicomguard_parrec",
    description:
      "Inspect, scan, or de-identify a Philips MRI PAR/REC (.PAR) research export header (text or Base64) preserving MRI physics, TR, FOV, scan duration & IMAGE INFORMATION slice rows.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Philips .PAR UTF-8 header text content" },
        base64: { type: "string", description: "Optional Base64-encoded .PAR bytes" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        stripComments: {
          type: "boolean",
          description: "Strip non-structural # comment lines (default: true)",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying PAR header",
        },
      },
    },
  },
  {
    name: "dicomguard_mrtrix",
    description:
      "Inspect, scan, or de-identify an MRtrix3 .mif diffusion MRI header + binary voxel file (Base64 or text) preserving dim, vox, layout, transform, dw_scheme, file offset & trailing voxels.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded MRtrix .mif bytes" },
        text: { type: "string", description: "Optional ASCII MRtrix header text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying MRtrix .mif header",
        },
      },
    },
  },
  {
    name: "dicomguard_fdf",
    description:
      "Inspect, scan, or de-identify a Varian/Agilent MRI .fdf C-style ASCII header + binary pixel file (Base64 or text) preserving rank, spatial_rank, matrix[], roi[], TE/TR, storage & trailing voxels.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded Varian .fdf bytes" },
        text: { type: "string", description: "Optional ASCII Varian .fdf header text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying Varian .fdf header",
        },
      },
    },
  },
  {
    name: "dicomguard_rda",
    description:
      "Inspect, scan, or de-identify a Siemens MRS spectroscopy .rda ASCII header + binary float64 FID file (Base64 or text) preserving Nucleus, MRFrequency, TR/TE, VectorSize, DwellTime & trailing FID.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded Siemens .rda bytes" },
        text: { type: "string", description: "Optional ASCII Siemens .rda header text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying Siemens .rda header",
        },
      },
    },
  },
  {
    name: "dicomguard_bruker",
    description:
      "Inspect, scan, or de-identify a Bruker ParaVision MRI JCAMP-DX parameter file (subject/acqp/method/visu_pars) preserving EchoTime, RepetitionTime, Matrix, Fov & SliceThick.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded Bruker JCAMP-DX bytes" },
        text: { type: "string", description: "Optional ASCII Bruker JCAMP-DX text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying Bruker JCAMP-DX header",
        },
      },
    },
  },
  {
    name: "dicomguard_aecg",
    description:
      "Inspect, scan, or de-identify an HL7 v3 Annotated ECG (aECG) clinical trial XML file preserving waveform <digits>, <scale>, <increment> & MDC_ECG_LEAD codes.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded HL7 aECG XML bytes" },
        text: { type: "string", description: "Optional ASCII HL7 aECG XML text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic UID remapping & date shifts",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying HL7 aECG XML",
        },
      },
    },
  },
  {
    name: "dicomguard_ishne",
    description:
      "Inspect, scan, or de-identify an ISHNE 1.0 binary Holter ECG (.ecg) file, recomputing header CRC-16 and preserving multi-lead waveforms bit-for-bit.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded ISHNE 1.0 .ecg bytes" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying ISHNE binary header",
        },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_vtk",
    description:
      "Inspect, scan, or de-identify a VTK Legacy (.vtk) medical surface or volume mesh, scrubbing line-2 title PHI & metadata comments while preserving POINTS/POLYGONS geometry.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded VTK .vtk bytes" },
        text: { type: "string", description: "Optional ASCII VTK .vtk text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying VTK file",
        },
      },
    },
  },
  {
    name: "dicomguard_stl",
    description:
      "Inspect, scan, or de-identify an ASCII or Binary STL (.stl) 3D-printed implant/surgical guide mesh while preserving triangle facets and geometry SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded ASCII or Binary .stl bytes" },
        text: { type: "string", description: "Optional ASCII .stl text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying STL mesh",
        },
      },
    },
  },
  {
    name: "dicomguard_ply",
    description:
      "Inspect, scan, or de-identify a Stanford PLY (.ply) 3D surgical/cranial surface mesh while preserving vertices, faces, and geometry SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded ASCII PLY .ply bytes" },
        text: { type: "string", description: "Optional ASCII PLY .ply text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying PLY mesh",
        },
      },
    },
  },
  {
    name: "dicomguard_obj",
    description:
      "Inspect, scan, or de-identify a Wavefront OBJ (.obj) 3D surgical/cranial surface mesh while preserving vertices, normals, faces, and geometry SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded Wavefront OBJ .obj bytes" },
        text: { type: "string", description: "Optional Wavefront OBJ .obj ASCII text" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying OBJ mesh",
        },
      },
    },
  },
  {
    name: "dicomguard_trk",
    description:
      "Inspect, scan, or de-identify a binary TrackVis (.trk) diffusion MRI tractography file while preserving vox_to_ras geometry and streamline SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded binary TrackVis .trk bytes" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying .trk file",
        },
      },
      required: ["base64"],
    },
  },
  {
    name: "dicomguard_tck",
    description:
      "Inspect, scan, or de-identify an MRtrix3 binary tractography (.tck) file while preserving datatype, track count, file offset, and binary streamline SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        base64: { type: "string", description: "Base64-encoded MRtrix3 .tck bytes" },
        profile: { type: "string", enum: ["basic", "retain-dates-shifted", "retain-device"] },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting",
        },
        scanOnly: {
          type: "boolean",
          description: "Audit only without modifying .tck streamlines",
        },
      },
      required: ["base64"],
    },
  },
] as const;

export function handleMcpRequest(req: JsonRpcRequest): JsonRpcResponse | null {
  const id = req.id ?? null;

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "dicomguard", version: MCP_SERVER_VERSION },
      },
    };
  }

  if (req.method === "notifications/initialized" || req.method === "ping") {
    return req.id === undefined ? null : { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const toolName = String(params.name ?? "");
    const args = (params.arguments ?? {}) as Record<string, unknown>;

    try {
      let data: unknown;
      if (toolName === "dicomguard_list_tags") {
        data = { total: DICOM_CONFIDENTIALITY_RULES.length, rules: DICOM_CONFIDENTIALITY_RULES };
      } else if (toolName === "dicomguard_dicomweb") {
        const rawJson = String(args.json ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        const keepPrivate = Boolean(args.keepPrivate);
        data = args.scanOnly
          ? scanDicomWebJson(rawJson, { profile, keepPrivate })
          : deidentifyDicomWebJson(rawJson, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
              keepPrivate,
            });
      } else if (toolName === "dicomguard_bids") {
        const rawJson = String(args.json ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        data = args.scanOnly
          ? scanBidsSidecar(rawJson, profile)
          : deidentifyBidsSidecar(rawJson, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
      } else if (toolName === "dicomguard_gifti") {
        const rawXml = String(args.xml ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        data = args.scanOnly
          ? scanGifti(rawXml, profile)
          : deidentifyGifti(rawXml, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
      } else if (toolName === "dicomguard_brainvision") {
        const rawText = String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        data = args.scanOnly
          ? scanBrainVision(rawText, profile)
          : deidentifyBrainVision(rawText, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
              anonymizeFilenames: Boolean(args.anonymizeFilenames),
            });
      } else if (toolName === "dicomguard_wfdb") {
        const rawText = String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        data = args.scanOnly
          ? scanWfdb(rawText, profile)
          : deidentifyWfdb(rawText, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
              anonymizeFilenames: Boolean(args.anonymizeFilenames),
            });
      } else if (toolName === "dicomguard_omexml") {
        const rawXml = String(args.xml ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        data = args.scanOnly
          ? scanOmeXml(rawXml, profile)
          : deidentifyOmeXml(rawXml, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
      } else if (toolName === "dicomguard_afni") {
        const input =
          typeof args.text === "string" && args.text.length > 0
            ? args.text
            : base64ToBytes(String(args.base64 ?? ""));
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanAfniHead(input, profile);
        } else {
          const res = deidentifyAfniHead(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
            stripHistory: args.stripHistory === undefined ? true : Boolean(args.stripHistory),
            stripNotes: args.stripNotes === undefined ? true : Boolean(args.stripNotes),
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_interfile") {
        const input =
          typeof args.text === "string" && args.text.length > 0
            ? args.text
            : base64ToBytes(String(args.base64 ?? ""));
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanInterfile(input, profile);
        } else {
          const res = deidentifyInterfile(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
            stripComments: args.stripComments === undefined ? true : Boolean(args.stripComments),
            anonymizeDataFile:
              args.anonymizeDataFile === undefined ? true : Boolean(args.anonymizeDataFile),
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_parrec") {
        const input =
          typeof args.text === "string" && args.text.length > 0
            ? args.text
            : base64ToBytes(String(args.base64 ?? ""));
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanParRec(input, profile);
        } else {
          const res = deidentifyParRec(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
            stripComments: args.stripComments === undefined ? true : Boolean(args.stripComments),
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_mrtrix") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanMrtrix(input, profile);
        } else {
          const res = deidentifyMrtrix(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_fdf") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanFdf(input, profile);
        } else {
          const res = deidentifyFdf(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_rda") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanRda(input, profile);
        } else {
          const res = deidentifyRda(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_bruker") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanBruker(input, profile);
        } else {
          const res = deidentifyBruker(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_aecg") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanAecg(input, profile);
        } else {
          const res = deidentifyAecg(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_ishne") {
        const bytes = base64ToBytes(String(args.base64 ?? ""));
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanIshne(bytes, profile);
        } else {
          const res = deidentifyIshne(bytes, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_vtk") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanVtk(input, profile);
        } else {
          const res = deidentifyVtk(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_stl") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanStl(input, profile);
        } else {
          const res = deidentifyStl(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_ply") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanPly(input, profile);
        } else {
          const res = deidentifyPly(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_obj") {
        const input =
          typeof args.base64 === "string" && args.base64.length > 0
            ? base64ToBytes(args.base64)
            : String(args.text ?? "");
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanObjBytes(input, profile);
        } else {
          const res = deidentifyObjBytes(input, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_trk") {
        const bytes = base64ToBytes(String(args.base64 ?? ""));
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanTrkBytes(bytes, profile);
        } else {
          const res = deidentifyTrkBytes(bytes, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else if (toolName === "dicomguard_tck") {
        const bytes = base64ToBytes(String(args.base64 ?? ""));
        const profile = (args.profile as DicomProfile) ?? "basic";
        if (args.scanOnly) {
          data = scanTck(bytes, profile);
        } else {
          const res = deidentifyTck(bytes, {
            profile,
            secret: typeof args.secret === "string" ? args.secret : undefined,
          });
          data = {
            ...res,
            outputBytes: undefined,
            cleanBase64: bytesToBase64(res.outputBytes),
          };
        }
      } else {
        const b64 = String(args.base64 ?? "");
        const bytes = base64ToBytes(b64);
        if (toolName === "dicomguard_inspect") {
          data = inspectDicom(bytes);
        } else if (toolName === "dicomguard_scan") {
          data = scanDicom(bytes, {
            profile: (args.profile as DicomProfile) ?? "basic",
            keepPrivate: Boolean(args.keepPrivate),
          });
        } else if (toolName === "dicomguard_burned_in_risk") {
          data = assessBurnedInRisk(parseDicomPart10(bytes));
        } else if (toolName === "dicomguard_deidentify_base64") {
          const res = deidentifyDicom(bytes, {
            profile: (args.profile as DicomProfile) ?? "basic",
            secret: typeof args.secret === "string" ? args.secret : undefined,
            keepPrivate: Boolean(args.keepPrivate),
          });
          data = {
            ...res,
            bytes: undefined,
            base64: bytesToBase64(res.bytes),
          };
        } else if (toolName === "dicomguard_nifti") {
          if (args.scanOnly) {
            data = scanNifti1(bytes);
          } else {
            const res = deidentifyNifti1(bytes, {
              clearExtensions:
                args.clearExtensions === undefined ? true : Boolean(args.clearExtensions),
              replacementDescrip:
                typeof args.replacementDescrip === "string" ? args.replacementDescrip : undefined,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_analyze") {
          if (args.scanOnly) {
            data = scanAnalyze75(bytes);
          } else {
            const res = deidentifyAnalyze75(bytes, {
              replacementDescrip:
                typeof args.replacementDescrip === "string" ? args.replacementDescrip : undefined,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_nrrd") {
          if (args.scanOnly) {
            data = scanNrrd(bytes, (args.profile as DicomProfile) ?? "basic");
          } else {
            const res = deidentifyNrrd(bytes, {
              profile: (args.profile as DicomProfile) ?? "basic",
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_mhd") {
          if (args.scanOnly) {
            data = scanMetaImage(bytes, (args.profile as DicomProfile) ?? "basic");
          } else {
            const res = deidentifyMetaImage(bytes, {
              profile: (args.profile as DicomProfile) ?? "basic",
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_mgh") {
          if (args.scanOnly) {
            data = scanMgh(bytes);
          } else {
            const res = deidentifyMgh(bytes, {
              keepScanParams:
                args.keepScanParams === undefined ? true : Boolean(args.keepScanParams),
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_edf") {
          const profile = (args.profile as DicomProfile) ?? "basic";
          if (args.scanOnly) {
            data = scanEdf(bytes, profile);
          } else {
            const res = deidentifyEdf(bytes, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_svs") {
          const profile = (args.profile as DicomProfile) ?? "basic";
          if (args.scanOnly) {
            data = scanSvsTiff(bytes, profile);
          } else {
            const res = deidentifySvsTiff(bytes, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else if (toolName === "dicomguard_dicomdir") {
          const profile = (args.profile as DicomProfile) ?? "basic";
          const keepPrivate = Boolean(args.keepPrivate);
          if (args.scanOnly) {
            data = scanDicomDir(bytes, { profile, keepPrivate });
          } else {
            const res = deidentifyDicomDir(bytes, {
              profile,
              secret: typeof args.secret === "string" ? args.secret : undefined,
              keepPrivate,
            });
            data = {
              ...res,
              outputBytes: undefined,
              cleanBase64: bytesToBase64(res.outputBytes),
            };
          }
        } else {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${toolName}` },
          };
        }
      }

      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  if (req.id === undefined) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startMcpServer(): void {
  process.stdin.setEncoding("utf-8");
  let buffer = "";
  process.stdin.on("data", (chunk: string) => {
    buffer += chunk;
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const req = JSON.parse(trimmed) as JsonRpcRequest;
        const resp = handleMcpRequest(req);
        if (resp) process.stdout.write(`${JSON.stringify(resp)}\n`);
      } catch (err) {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: err instanceof Error ? err.message : "Parse error" },
          })}\n`,
        );
      }
    }
  });
}
