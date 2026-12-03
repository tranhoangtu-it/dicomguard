<div align="center">

# dicomguard

**Zero-dependency binary DICOM Part 10 inspector, NEMA PS3.15 de-identifier, burned-in pixel PHI risk detector & MCP server — 100% offline.**

[![CI](https://github.com/tranhoangtu-it/dicomguard/actions/workflows/ci.yml/badge.svg)](https://github.com/tranhoangtu-it/dicomguard/actions/workflows/ci.yml)
[![Live Playground](https://img.shields.io/badge/Live_Playground-100%25_Offline-38BDF8?style=flat&logo=googlechrome&logoColor=white)](https://tranhoangtu-it.github.io/dicomguard/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10B981.svg)](package.json)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

```bash
npx dicomguard scan ./dicom-studies --fail-on high
```

**[Try the 100% Offline Browser Playground](https://tranhoangtu-it.github.io/dicomguard/)** — drag and drop real `.dcm` studies or sample CT / high-risk Ultrasound fixtures directly in your browser tab with **zero uploads**, inspect `(gggg,eeee)` elements, verify `PixelData` SHA-256 unchanged, and download `.safe.dcm` + signed `uid-vault.json`.

<p align="center">
  <img src="assets/quickstart-demo.svg" alt="dicomguard Binary DICOM NEMA PS3.15 Demo" width="820" />
</p>

</div>

---

## Why `dicomguard`?

Radiology AI teams and medical-imaging engineers preparing `.dcm` datasets hit four recurring failure modes:

1. **Corrupted Binary Headers & Group `0002` Lengths** — Hand-rolled scripts that replace patient strings in binary DICOM break odd-length VR padding or leave `(0002,0000)` `FileMetaInformationGroupLength` stale so PACS/VNA viewers reject the file. `dicomguard` re-serializes Part 10 cleanly with valid even padding and recomputed `(0002,0000)` + synchronized `(0002,0003)` / `(0008,0018)` UIDs.
2. **Broken Multi-Slice Study/Series Referential Integrity** — Randomizing `StudyInstanceUID` / `SeriesInstanceUID` per slice breaks 3D CT/MRI reconstruction. `dicomguard` uses deterministic HMAC-SHA256 `2.25.<uint128>` OID derivation across slices and exports an HMAC-signed `UidVault`.
3. **Hidden Odd-Group Private Tags & Nested `SQ` Sequences** — Vendor private blocks (`(0009,xxxx)`, `(0019,xxxx)`) and nested DICOM sequences (`VR = "SQ"`, such as `0008,1115`) often store plaintext clinician notes, accession numbers, or un-remapped UIDs. `dicomguard` recursively audits and scrubs nested `SQ` sequence items while stripping odd-group private tags by default (`--keep-private` opt-out).
4. **Silent Burned-In Pixel PHI** — Ultrasound (`US`), Secondary Capture (`SC`), and screen-save series often rasterize patient banners into pixel buffers. `dicomguard` flags high-risk modalities, `ImageType` (`SECONDARY`/`SCREEN`), `(0028,0301) BurnedInAnnotation`, `(0018,6011)`, and `(60xx,3000)` `OverlayData`.

---

## Quick Start

```bash
# Generate synthetic CT, high-risk Ultrasound, DICOM Structured Report (SR), or Brain MRI NIfTI-1 (.nii) fixtures
npx dicomguard sample --preset ct-chest -o sample-ct.dcm
npx dicomguard sample --preset ultrasound-burned -o sample-us.dcm
npx dicomguard sample --preset sr-report -o sample-sr.dcm
npx dicomguard sample --preset nifti-brain -o brain.nii
npx dicomguard sample --preset nrrd-slicer -o volume.nrrd
npx dicomguard sample --preset mha-elastix -o volume.mha
npx dicomguard sample --preset mgh-freesurfer -o brain.mgh
npx dicomguard sample --preset bids-sidecar -o sub-01_T1w.json
npx dicomguard sample --preset gifti-surface -o lh.pial.gii
npx dicomguard sample --preset edf-eeg -o sleep-study.edf
npx dicomguard sample --preset svs-pathology -o biopsy-slide.svs
npx dicomguard sample --preset dicomdir -o DICOMDIR
npx dicomguard sample --preset brainvision -o sub-01_eeg.vhdr
npx dicomguard sample --preset wfdb -o ecg-telemetry.hea
npx dicomguard sample --preset omexml -o sample.ome.xml
npx dicomguard sample --preset analyze -o brain.hdr
npx dicomguard sample --preset afni -o anat+orig.HEAD
npx dicomguard sample --preset interfile -o pet-study.hdr
npx dicomguard sample --preset parrec -o mri-study.PAR
npx dicomguard sample --preset mrtrix -o dwi.mif
npx dicomguard sample --preset fdf -o mri.fdf
npx dicomguard sample --preset rda -o spec.rda
npx dicomguard sample --preset bruker -o subject
npx dicomguard sample --preset aecg -o trial-ecg.aecg.xml
npx dicomguard sample --preset ishne -o holter.ecg
npx dicomguard sample --preset vtk -o aorta.vtk
npx dicomguard sample --preset stl -o cranial-implant.stl
npx dicomguard sample --preset ply -o craniofacial-mesh.ply
npx dicomguard sample --preset obj -o craniofacial-mesh.obj
npx dicomguard sample --preset trk -o corticospinal.trk
npx dicomguard sample --preset tck -o corticospinal.tck

# Audit or de-identify MRtrix3 binary tractography (.tck) files preserving datatype, count, file offset & streamlines bit-for-bit
npx dicomguard tck corticospinal.tck --profile retain-dates-shifted --secret "$UID_KEY" -o corticospinal.safe.tck

# Audit or de-identify binary TrackVis (.trk) DTI tractography files preserving vox_to_ras & fiber streamlines bit-for-bit
npx dicomguard trk corticospinal.trk --profile retain-dates-shifted --secret "$UID_KEY" -o corticospinal.safe.trk

# Audit or de-identify Wavefront OBJ (.obj) 3D surgical meshes preserving vertices & faces bit-for-bit
npx dicomguard obj craniofacial-mesh.obj --profile retain-dates-shifted --secret "$UID_KEY" -o craniofacial-mesh.safe.obj

# Audit or de-identify Stanford PLY (.ply) 3D surgical meshes preserving vertices & faces bit-for-bit
npx dicomguard ply craniofacial-mesh.ply --profile retain-dates-shifted --secret "$UID_KEY" -o craniofacial-mesh.safe.ply

# Audit or de-identify ASCII/Binary STL (.stl) 3D-printed implant/surgical guide meshes preserving triangles bit-for-bit
npx dicomguard stl cranial-implant.stl --profile retain-dates-shifted --secret "$UID_KEY" -o cranial-implant.safe.stl

# Audit or de-identify VTK Legacy (.vtk) medical surface & volume headers preserving POINTS/POLYGONS geometry
npx dicomguard vtk aorta.vtk --profile retain-dates-shifted --secret "$UID_KEY" -o aorta.safe.vtk

# Audit or de-identify ISHNE 1.0 Holter ECG (.ecg) binary headers preserving 3-lead waveforms bit-for-bit & recomputing CRC-16
npx dicomguard ishne holter.ecg --profile retain-dates-shifted --secret "$UID_KEY" -o holter.safe.ecg

# Audit or de-identify HL7 v3 Annotated ECG (aECG) XML preserving waveform <digits>, <scale>, <increment> & MDC_ECG_LEAD codes
npx dicomguard aecg trial-ecg.aecg.xml --profile retain-dates-shifted --secret "$UID_KEY" -o trial-ecg.safe.xml

# Audit or de-identify Bruker ParaVision MRI JCAMP-DX files (subject/acqp/visu_pars) preserving EchoTime, RepetitionTime, Matrix, Fov & SliceThick
npx dicomguard bruker subject --profile retain-dates-shifted --secret "$UID_KEY" -o subject.safe

# Audit or de-identify Siemens MRS spectroscopy (.rda) headers + binary float64 FID preserving Nucleus, MRFrequency, TR/TE, VectorSize & trailing FID byte-for-bit
npx dicomguard rda spec.rda --profile retain-dates-shifted --secret "$UID_KEY" -o spec.safe.rda

# Audit or de-identify Varian/Agilent MRI (.fdf) C-style headers + binary pixels preserving rank, matrix[], roi[], TE/TR & trailing pixels byte-for-bit
npx dicomguard fdf mri.fdf --profile retain-dates-shifted --secret "$UID_KEY" -o mri.safe.fdf

# Audit or de-identify MRtrix3 (.mif) diffusion MRI headers + binary voxels preserving dim, vox, dw_scheme, file offset & trailing voxels byte-for-bit
npx dicomguard mrtrix dwi.mif --profile retain-dates-shifted --secret "$UID_KEY" -o dwi.safe.mif

# Audit or de-identify Philips MRI PAR/REC (.PAR) research export headers preserving TR, FOV, acquisition physics & IMAGE INFORMATION rows
npx dicomguard parrec mri-study.PAR --profile retain-dates-shifted --secret "$UID_KEY" -o mri-study.safe.PAR

# Audit or de-identify Interfile 3.3 PET/SPECT nuclear medicine headers preserving matrix, pixel scaling, isotope & radiopharmaceutical
npx dicomguard interfile pet-study.hdr --profile retain-dates-shifted --secret "$UID_KEY" -o pet-study.safe.hdr

# Audit or de-identify AFNI (.HEAD) 3D/4D neuroimaging headers preserving geometry, DELTA, ORIGIN & BRICK_* matrices
npx dicomguard afni anat+orig.HEAD --profile retain-dates-shifted --secret "$UID_KEY" -o anat.safe+orig.HEAD

# Audit or de-identify Analyze 7.5 (.hdr) neuroimaging headers preserving dim[], pixdim[], orient & originator
npx dicomguard analyze brain.hdr -o brain.safe.hdr

# Audit or de-identify OME-XML (.ome.xml) microscopy metadata preserving Pixels dimensions & channels
npx dicomguard omexml sample.ome.xml --profile retain-dates-shifted --secret "$UID_KEY" -o sample.safe.ome.xml

# Audit or de-identify PhysioNet WFDB (.hea) waveform telemetry headers preserving signals, gains & sampling frequency
npx dicomguard wfdb ecg-telemetry.hea --profile retain-dates-shifted --secret "$UID_KEY" -o ecg-telemetry.safe.hea

# Audit or de-identify BrainVision (.vhdr/.vmrk) BIDS-EEG headers & markers preserving channels and sample offsets
npx dicomguard brainvision sub-01_eeg.vhdr --profile retain-dates-shifted --secret "$UID_KEY" -o sub-01_eeg.safe.vhdr

# Audit or de-identify DICOMDIR Media Storage Directories preserving hierarchy & (0004,1500) ReferencedFileID pointers
npx dicomguard dicomdir DICOMDIR --profile retain-dates-shifted --secret "$UID_KEY" -o DICOMDIR.safe

# Audit or de-identify Digital Pathology Aperio SVS / OME-TIFF whole-slide images preserving tile/strip pixels bit-for-bit
npx dicomguard svs biopsy-slide.svs --profile retain-dates-shifted --secret "$UID_KEY" -o biopsy-slide.safe.svs

# Audit or de-identify EDF/EDF+/BDF (.edf/.bdf) clinical EEG/PSG waveforms preserving channels & signal records bit-for-bit
npx dicomguard edf sleep-study.edf --profile retain-dates-shifted --secret "$UID_KEY" -o sleep-study.safe.edf

# Audit or de-identify GIfTI (.gii) cortical surface XML preserving vertices, triangles, LabelTable & matrices while stripping provenance & UIDs
npx dicomguard gifti lh.pial.gii --profile retain-dates-shifted --secret "$UID_KEY" -o lh.pial.safe.gii

# Audit or de-identify NIfTI-1 (.nii) neuroimaging volumes (zeroes db_name/descrip/aux_file/intent_name & extensions while keeping 3D/4D voxels SHA-256 identical)
npx dicomguard nifti brain.nii -o brain.safe.nii

# Audit or de-identify NRRD (.nrrd/.nhdr) 3D Slicer volumes (strips # comments, remaps UIDs to 2.25.*, keeps spatial geometry & binary voxels SHA-256 identical)
npx dicomguard nrrd volume.nrrd --profile retain-dates-shifted --secret "$UID_KEY" -o volume.safe.nrrd

# Audit or de-identify ITK / SimpleITK / Elastix MetaImage (.mhd/.mha) volumes preserving TransformMatrix, Offset, ElementSpacing & binary voxels SHA-256 identical
npx dicomguard mhd volume.mha --profile retain-dates-shifted --secret "$UID_KEY" -o volume.safe.mha

# Audit or de-identify FreeSurfer (.mgh) 3D/4D neuroimaging volumes preserving RAS cosines, TR/TE/TI/FOV floats & voxels while stripping provenance footer tags
npx dicomguard mgh brain.mgh -o brain.safe.mgh

# Audit or de-identify neuroimaging BIDS JSON sidecars (dcm2niix) preserving MRI physics (TR, TE, FlipAngle, SliceTiming) while scrubbing leaked PHI
npx dicomguard bids sub-01_T1w.json --profile retain-dates-shifted --secret "$UID_KEY" -o sub-01_T1w.safe.json

# Inspect binary headers, private tags, burned-in risk, and PixelData SHA-256
npx dicomguard inspect sample-ct.dcm

# Audit a directory (outputs: text, --json, --sarif, --markdown, --junit, --badge)
npx dicomguard scan ./studies --sarif -o dicomguard.sarif

# De-identify per NEMA PS3.15 (preserves 7FE0,0010 PixelData byte-for-byte)
npx dicomguard clean sample-ct.dcm --secret "$UID_KEY" --vault-out uid-vault.json -o sample-ct.safe.dcm

# Batch-anonymize a multi-slice CT/MR study folder sharing a single signed UidVault
npx dicomguard clean-dir ./ct-study --secret "$UID_KEY" --vault-out uid-vault.json -o ./ct-study-safe

# Audit or de-identify DICOMweb PS3.18 JSON / QIDO-RS study arrays preserving PixelData BulkDataURI
npx dicomguard dicomweb qido-studies.json --profile retain-dates-shifted --secret "$UID_KEY" -o qido-studies.safe.json

# Shift clinical/birth dates deterministically while preserving intervals
npx dicomguard clean sample-ct.dcm --profile retain-dates-shifted --secret "$UID_KEY" -o sample-ct.shifted.dcm

# Install git pre-commit hook blocking staged .dcm files with unredacted PHI (also via .pre-commit-hooks.yaml)
npx dicomguard guard install
```

---

## MCP Server (Claude Desktop, Cursor, VS Code, Codex, Gemini CLI)

Expose all 34 offline neuroimaging, spectroscopy, 3D surgical mesh, cardiology ECG, nuclear medicine, pathology, microscopy, waveform & DICOM tools (`dicomguard_inspect`, `dicomguard_scan`, `dicomguard_deidentify_base64`, `dicomguard_burned_in_risk`, `dicomguard_list_tags`, `dicomguard_dicomweb`, `dicomguard_nifti`, `dicomguard_nrrd`, `dicomguard_mhd`, `dicomguard_bids`, `dicomguard_mgh`, `dicomguard_gifti`, `dicomguard_edf`, `dicomguard_svs`, `dicomguard_dicomdir`, `dicomguard_brainvision`, `dicomguard_wfdb`, `dicomguard_omexml`, `dicomguard_analyze`, `dicomguard_afni`, `dicomguard_interfile`, `dicomguard_parrec`, `dicomguard_mrtrix`, `dicomguard_fdf`, `dicomguard_rda`, `dicomguard_bruker`, `dicomguard_aecg`, `dicomguard_ishne`, `dicomguard_vtk`, `dicomguard_stl`, `dicomguard_ply`, `dicomguard_obj`, `dicomguard_trk`, `dicomguard_tck`) via stdio JSON-RPC 2.0:

```json
{
  "mcpServers": {
    "dicomguard": {
      "command": "npx",
      "args": ["-y", "dicomguard", "mcp"]
    }
  }
}
```

Or manage/install alongside your existing stack via [`mcphub`](https://github.com/tranhoangtu-it/mcphub) and [`mcpman`](https://github.com/tranhoangtu-it/mcpman).

---

## GitHub Action (`@v1`)

```yaml
- name: DICOM Confidentiality Gate
  uses: tranhoangtu-it/dicomguard@v1
  with:
    target: "./dicom-fixtures"
    profile: "basic"
    fail-on: "high"
    sarif-file: "dicomguard.sarif"
```

---

## TypeScript / JavaScript SDK (Node & Browser)

```ts
import {
  buildSampleDicomBytes,
  deidentifyDicom,
  deidentifyDicomSeries,
  inspectDicom,
  scanDicom,
  verifyUidVault,
} from "dicomguard";

const raw = buildSampleDicomBytes("ct-chest");
const before = scanDicom(raw, { file: "ct.dcm" });
const result = deidentifyDicom(raw, { profile: "basic", secret: "pacs-key" });

console.log(result.pixelDataIntact); // true (SHA-256 identical)
console.log(scanDicom(result.bytes).score); // 100
console.log(verifyUidVault(result.vault, "pacs-key")); // true
```

---

## Related Open-Source Security & Healthcare Tools

- **[`phiguard`](https://github.com/tranhoangtu-it/phiguard)** — Zero-dependency offline PHI de-identification, HIPAA / VN QĐ 4750 / JP APPI guardrails & MCP server for HL7 FHIR, HL7v2, and clinical notes ([Live Playground](https://tranhoangtu-it.github.io/phiguard/)).
- **[`clawleak`](https://github.com/tranhoangtu-it/clawleak)** — Find, losslessly redact, and block plaintext API keys leaked into AI coding agents (`0` deps, 100% offline).
- **[`mcphub`](https://github.com/tranhoangtu-it/mcphub)** — Curated hub & CLI for verified MCP servers.
- **[`mcpman`](https://github.com/tranhoangtu-it/mcpman)** — Universal package manager & security auditor for MCP servers.

---

## License

[MIT](LICENSE) © 2026 [Tran Hoang Tu](https://github.com/tranhoangtu-it)
