import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { getDicomGuardStatus, installDicomGuards } from "./guard.js";
import {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  buildMultiDicomReport,
  buildSampleAecgBytes,
  buildSampleAfniHeadText,
  buildSampleAnalyze75Bytes,
  buildSampleBidsSidecarJson,
  buildSampleBrainVisionText,
  buildSampleBrukerBytes,
  buildSampleDicomBytes,
  buildSampleDicomDirBytes,
  buildSampleEdfBytes,
  buildSampleFdfBytes,
  buildSampleGifti,
  buildSampleInterfileText,
  buildSampleIshneBytes,
  buildSampleMetaImageBytes,
  buildSampleMghBytes,
  buildSampleMrtrixBytes,
  buildSampleNifti1Bytes,
  buildSampleNrrdBytes,
  buildSampleObjBytes,
  buildSampleOmeXmlText,
  buildSampleParRecText,
  buildSamplePlyBytes,
  buildSampleRdaBytes,
  buildSampleStlBytes,
  buildSampleSvsBytes,
  buildSampleTckBytes,
  buildSampleTrkBytes,
  buildSampleVtkBytes,
  buildSampleWfdbText,
  deidentifyAecg,
  deidentifyAfniHead,
  deidentifyAnalyze75,
  deidentifyBidsSidecar,
  deidentifyBrainVision,
  deidentifyBruker,
  deidentifyDicom,
  deidentifyDicomDir,
  deidentifyDicomSeries,
  deidentifyDicomWebJson,
  deidentifyEdf,
  deidentifyFdf,
  deidentifyGifti,
  deidentifyInterfile,
  deidentifyIshne,
  deidentifyMetaImage,
  deidentifyMgh,
  deidentifyMrtrix,
  deidentifyNifti1,
  deidentifyNrrd,
  deidentifyObjBytes,
  deidentifyOmeXml,
  deidentifyParRec,
  deidentifyPly,
  deidentifyRda,
  deidentifyStl,
  deidentifySvsTiff,
  deidentifyTck,
  deidentifyTrkBytes,
  deidentifyVtk,
  deidentifyWfdb,
  formatDicomBadgeMarkdown,
  formatDicomScanJson,
  formatDicomScanJunit,
  formatDicomScanMarkdown,
  formatDicomScanSarif,
  inspectAecg,
  inspectAfniHead,
  inspectAnalyze75,
  inspectBidsSidecar,
  inspectBrainVision,
  inspectBruker,
  inspectDicom,
  inspectDicomDir,
  inspectEdf,
  inspectFdf,
  inspectGifti,
  inspectInterfile,
  inspectIshne,
  inspectMetaImage,
  inspectMgh,
  inspectMrtrix,
  inspectNifti1,
  inspectNrrd,
  inspectObjBytes,
  inspectOmeXml,
  inspectParRec,
  inspectPly,
  inspectRda,
  inspectStl,
  inspectSvsTiff,
  inspectTck,
  inspectTrkBytes,
  inspectVtk,
  inspectWfdb,
  scanAecg,
  scanAfniHead,
  scanAnalyze75,
  scanBidsSidecar,
  scanBrainVision,
  scanBruker,
  scanDicom,
  scanDicomDir,
  scanDicomWebJson,
  scanEdf,
  scanFdf,
  scanGifti,
  scanInterfile,
  scanIshne,
  scanMetaImage,
  scanMgh,
  scanMrtrix,
  scanNifti1,
  scanNrrd,
  scanObjBytes,
  scanOmeXml,
  scanParRec,
  scanPly,
  scanRda,
  scanStl,
  scanSvsTiff,
  scanTck,
  scanTrkBytes,
  scanVtk,
  scanWfdb,
} from "./index.js";
import { startMcpServer } from "./mcp-server.js";
import type { DicomFileScanResult, DicomProfile, Severity, UidVaultData } from "./types.js";

const IGNORED_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".venv", "__pycache__"]);
const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function printHelp(): void {
  console.log(`dicomguard v${APP_VERSION} — Zero-dependency Binary DICOM Part 10 & NEMA PS3.15 De-identifier

Usage:
  dicomguard inspect <file.dcm>         Dump DICOM Transfer Syntax, tags, private attrs & PixelData SHA-256
  dicomguard scan [path...]             Audit .dcm files/dirs for unredacted PHI & burned-in risk
  dicomguard clean <file.dcm>           Anonymize binary DICOM per NEMA PS3.15 (PixelData preserved byte-for-byte)
  dicomguard clean-dir <in-dir>         Batch-anonymize multi-slice DICOM studies sharing one signed UidVault
  dicomguard dicomweb <file.json>       Audit or de-identify DICOMweb PS3.18 JSON / QIDO-RS payloads
  dicomguard nifti <file.nii>           Audit or de-identify NIfTI-1 (.nii) brain MRI headers (voxels preserved)
  dicomguard nrrd <file.nrrd>           Audit or de-identify NRRD (.nrrd/.nhdr) 3D Slicer volume headers
  dicomguard mhd <file.mhd|file.mha>    Audit or de-identify ITK / Elastix MetaImage volume headers
  dicomguard mgh <file.mgh>             Audit or de-identify FreeSurfer (.mgh) volume provenance tags
  dicomguard bids <file.json>           Audit or de-identify BIDS neuroimaging JSON sidecar (dcm2niix)
  dicomguard gifti <file.gii>           Audit or de-identify GIfTI (.gii) cortical surface XML metadata
  dicomguard edf <file.edf>             Audit or de-identify EDF/EDF+/BDF (.edf/.bdf) clinical EEG/PSG waveforms
  dicomguard brainvision <file.vhdr>    Audit or de-identify BIDS-EEG BrainVision (.vhdr/.vmrk) headers & markers
  dicomguard wfdb <file.hea>            Audit or de-identify PhysioNet WFDB (.hea) waveform headers
  dicomguard omexml <file.ome.xml>      Audit or de-identify OME-XML microscopy metadata headers
  dicomguard analyze <file.hdr>         Audit or de-identify Analyze 7.5 (.hdr) neuroimaging headers
  dicomguard afni <file.HEAD>           Audit or de-identify AFNI (.HEAD) 3D/4D neuroimaging headers
  dicomguard interfile <file.hdr>       Audit or de-identify Interfile 3.3 PET/SPECT nuclear medicine headers
  dicomguard parrec <file.PAR>          Audit or de-identify Philips MRI PAR/REC (.PAR) research export headers
  dicomguard mrtrix <file.mif>          Audit or de-identify MRtrix3 (.mif) diffusion MRI headers + binary voxels
  dicomguard fdf <file.fdf>             Audit or de-identify Varian/Agilent MRI (.fdf) headers + binary pixels
  dicomguard rda <file.rda>             Audit or de-identify Siemens MRS spectroscopy (.rda) headers + binary FID
  dicomguard bruker <subject|acqp>      Audit or de-identify Bruker ParaVision MRI JCAMP-DX parameter files
  dicomguard aecg <file.aecg.xml>       Audit or de-identify HL7 v3 Annotated ECG (aECG) XML waveforms
  dicomguard ishne <file.ecg>           Audit or de-identify ISHNE 1.0 binary Holter ECG (.ecg) waveforms
  dicomguard vtk <file.vtk>             Audit or de-identify VTK Legacy ASCII (.vtk) medical surface & volume headers
  dicomguard stl <file.stl>             Audit or de-identify ASCII & Binary STL (.stl) 3D surgical meshes
  dicomguard ply <file.ply>             Audit or de-identify Stanford PLY (.ply) 3D surgical/cranial surface meshes
  dicomguard obj <file.obj>             Audit or de-identify Wavefront OBJ (.obj) 3D surgical/cranial surface meshes
  dicomguard trk <file.trk>             Audit or de-identify binary TrackVis (.trk) DTI tractography files
  dicomguard svs <file.svs>             Audit or de-identify Aperio SVS / OME-TIFF whole-slide pathology images
  dicomguard dicomdir <DICOMDIR>        Audit or de-identify DICOMDIR Media Storage Directory (0004,1220)
  dicomguard sample -o <file.dcm>       Generate a synthetic binary DICOM Part 10, DICOMDIR, NIfTI-1, Analyze 7.5, AFNI .HEAD, Interfile, PAR/REC, MRtrix .mif, Varian .fdf, Siemens .rda, Bruker subject, HL7 aECG XML, ISHNE .ecg, VTK .vtk, STL .stl, PLY .ply, OBJ .obj, TRK .trk, NRRD, MetaImage, FreeSurfer MGH, BIDS, BrainVision, WFDB, OME-XML, GIfTI, EDF+, or SVS fixture
  dicomguard tags                       List built-in NEMA PS3.15 Table E.1-1 confidentiality rules
  dicomguard guard <install|status>     Install git pre-commit (.dcm --staged) & .mcp.json configuration
  dicomguard mcp                        Start stdio JSON-RPC 2.0 MCP server

Options:
  --profile <basic|retain-dates-shifted|retain-device>     NEMA profile (default: basic)
  --preset <ct-chest|ultrasound-burned|sr-report|dicomdir|nifti-brain|analyze|afni|interfile|parrec|mrtrix|fdf|rda|bruker|aecg|ishne|vtk|stl|ply|obj|trk|nrrd-slicer|mha-elastix|mgh-freesurfer|bids-sidecar|brainvision|wfdb|omexml|gifti-surface|edf-eeg|svs-pathology> Sample preset for 'sample' command
  --keep-private                                        Retain odd-group private vendor tags
  --secret <key>                                        HMAC secret for deterministic 2.25.* UIDs & shifts
  --vault <vault.json>                                  Reuse existing UidVault for cross-slice consistency
  --vault-out <vault.json>                              Write signed UidVault JSON
  -o, --output <path>                                   Output path (.dcm or scan report)
  --write                                               Update .dcm in-place with .dicomguard.bak backup
  --staged                                              Scan only git staged .dcm/.dicom files
  --dry-run                                             Preview guard hooks without writing files
  --no-tip                                              Suppress interactive GitHub star tip banner
  --json | --sarif | --markdown | --junit | --badge     Output format
  --summary-only                                        Omit tag finding rows in Markdown
  --fail-on <critical|high|medium|low>                  Exit 1 if severity threshold reached
  --min-score <0..100>                                  Exit 1 if confidentiality score drops below limit
  -v, --version                                         Show version
  -h, --help                                            Show help
`);
}

function isDicomFile(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".dcm" || ext === ".dicom") return true;
  if (ext !== "") return false;
  try {
    const fd = fs.openSync(filePath, "r");
    const buf = Buffer.alloc(132);
    const bytesRead = fs.readSync(fd, buf, 0, 132, 0);
    fs.closeSync(fd);
    return bytesRead >= 132 && buf.subarray(128, 132).toString("ascii") === "DICM";
  } catch {
    return false;
  }
}

function collectDicomFiles(target: string): string[] {
  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) {
    throw new Error(`Path not found: ${target}`);
  }
  if (fs.statSync(abs).isFile()) {
    return [abs];
  }
  const out: string[] = [];
  for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(abs, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectDicomFiles(full));
    } else if (entry.isFile() && isDicomFile(full)) {
      out.push(full);
    }
  }
  return out;
}

function collectStagedDicomFiles(cwd: string): string[] {
  try {
    const out = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACMR"], {
      cwd,
      encoding: "utf-8",
    });
    return out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .map((rel) => path.resolve(cwd, rel))
      .filter((abs) => fs.existsSync(abs) && fs.statSync(abs).isFile() && isDicomFile(abs));
  } catch {
    return [];
  }
}

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "-o" || arg === "--output") {
      flags.output = argv[i + 1] ?? "";
      i += 1;
    } else if (arg.startsWith("--")) {
      const [rawKey, eqVal] = arg.slice(2).split("=", 2);
      const key = rawKey ?? "";
      if (eqVal !== undefined) {
        flags[key] = eqVal;
      } else if (
        [
          "profile",
          "preset",
          "secret",
          "vault",
          "vault-out",
          "output",
          "fail-on",
          "min-score",
        ].includes(key)
      ) {
        flags[key] = argv[i + 1] ?? "";
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }

  const known = new Set([
    "inspect",
    "scan",
    "clean",
    "clean-dir",
    "dicomweb",
    "nifti",
    "nrrd",
    "mhd",
    "mgh",
    "bids",
    "gifti",
    "edf",
    "brainvision",
    "wfdb",
    "omexml",
    "analyze",
    "afni",
    "interfile",
    "parrec",
    "mrtrix",
    "fdf",
    "rda",
    "bruker",
    "aecg",
    "ishne",
    "vtk",
    "stl",
    "ply",
    "obj",
    "trk",
    "tck",
    "svs",
    "dicomdir",
    "sample",
    "tags",
    "guard",
    "mcp",
  ]);
  const first = positionals[0] ?? "";
  if (known.has(first)) {
    return { command: first, positionals: positionals.slice(1), flags };
  }
  return { command: "scan", positionals, flags };
}

function writeTextOut(filePath: string, content: string): void {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, "utf-8");
}

function main(): void {
  const { command, positionals, flags } = parseCliArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(APP_VERSION);
    return;
  }
  if (flags.help) {
    printHelp();
    return;
  }

  const profile = ((flags.profile as string) || "basic") as DicomProfile;
  const secret = typeof flags.secret === "string" ? flags.secret : undefined;
  const outputPath = typeof flags.output === "string" ? flags.output : undefined;
  const keepPrivate = Boolean(flags["keep-private"]);

  if (command === "mcp") {
    startMcpServer();
    return;
  }

  if (command === "tags") {
    if (flags.json) {
      console.log(
        JSON.stringify(
          { total: DICOM_CONFIDENTIALITY_RULES.length, rules: DICOM_CONFIDENTIALITY_RULES },
          null,
          2,
        ),
      );
      return;
    }
    console.log(`\ndicomguard NEMA PS3.15 Rules (${DICOM_CONFIDENTIALITY_RULES.length})\n`);
    for (const r of DICOM_CONFIDENTIALITY_RULES) {
      console.log(`  (${r.tag}) [${r.vr}] [${r.action}] ${r.name} (${r.severity.toUpperCase()})`);
    }
    console.log();
    return;
  }

  if (command === "sample") {
    const rawPreset = String(flags.preset ?? "ct-chest");
    if (rawPreset === "nifti-brain") {
      const bytes = buildSampleNifti1Bytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-nifti-brain.nii";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes NIfTI-1 brain MRI sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "nrrd-slicer") {
      const bytes = buildSampleNrrdBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-nrrd-slicer.nrrd";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes NRRD volume sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "mha-elastix") {
      const bytes = buildSampleMetaImageBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-mha-elastix.mha";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes MetaImage volume sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "mgh-freesurfer") {
      const bytes = buildSampleMghBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-mgh-freesurfer.mgh";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes FreeSurfer MGH volume sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "bids-sidecar") {
      const jsonText = buildSampleBidsSidecarJson();
      const outFile = outputPath ?? positionals[0] ?? "sample-bids-T1w.json";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, `${jsonText}\n`);
      console.log(`Generated ${jsonText.length} chars BIDS sidecar JSON sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "brainvision") {
      const bvText = buildSampleBrainVisionText("vhdr");
      const outFile = outputPath ?? positionals[0] ?? "sample-eeg.vhdr";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, `${bvText}\n`);
      console.log(
        `Generated ${bvText.length} chars BrainVision .vhdr header sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "wfdb") {
      const wfdbText = buildSampleWfdbText();
      const outFile = outputPath ?? positionals[0] ?? "sample-ecg.hea";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, `${wfdbText}\n`);
      console.log(`Generated ${wfdbText.length} chars PhysioNet WFDB .hea sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "omexml") {
      const omeText = buildSampleOmeXmlText();
      const outFile = outputPath ?? positionals[0] ?? "sample.ome.xml";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, `${omeText}\n`);
      console.log(
        `Generated ${omeText.length} chars OME-XML microscopy metadata sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "gifti-surface") {
      const xmlText = buildSampleGifti();
      const outFile = outputPath ?? positionals[0] ?? "sample-cortical.gii";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, `${xmlText}\n`);
      console.log(`Generated ${xmlText.length} chars GIfTI surface XML sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "edf-eeg") {
      const bytes = buildSampleEdfBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-eeg.edf";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes EDF+ clinical EEG sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "analyze") {
      const bytes = buildSampleAnalyze75Bytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-brain.hdr";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes Analyze 7.5 .hdr sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "afni") {
      const afniText = buildSampleAfniHeadText();
      const outFile = outputPath ?? positionals[0] ?? "sample+orig.HEAD";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, afniText);
      console.log(`Generated ${afniText.length} chars AFNI .HEAD sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "interfile") {
      const interfileText = buildSampleInterfileText();
      const outFile = outputPath ?? positionals[0] ?? "sample-pet.hdr";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, interfileText);
      console.log(`Generated ${interfileText.length} chars Interfile .hdr sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "parrec") {
      const parrecText = buildSampleParRecText();
      const outFile = outputPath ?? positionals[0] ?? "sample-mri.PAR";
      const resolved = path.resolve(outFile);
      writeTextOut(resolved, parrecText);
      console.log(
        `Generated ${parrecText.length} chars Philips PAR/REC .PAR sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "mrtrix") {
      const bytes = buildSampleMrtrixBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-dwi.mif";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes MRtrix3 .mif diffusion sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "fdf") {
      const bytes = buildSampleFdfBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-mri.fdf";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes Varian .fdf MRI sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "rda") {
      const bytes = buildSampleRdaBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-mrs.rda";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes Siemens .rda MRS sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "bruker") {
      const bytes = buildSampleBrukerBytes();
      const outFile = outputPath ?? positionals[0] ?? "subject";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes Bruker ParaVision JCAMP-DX sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "aecg") {
      const bytes = buildSampleAecgBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.aecg.xml";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(`Generated ${bytes.length} bytes HL7 Annotated ECG XML sample -> ${resolved}`);
      return;
    }
    if (rawPreset === "ishne") {
      const bytes = buildSampleIshneBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.ecg";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes ISHNE 1.0 Holter ECG binary sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "vtk") {
      const bytes = buildSampleVtkBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.vtk";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes VTK Legacy ASCII medical surface sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "stl") {
      const bytes = buildSampleStlBytes("ascii");
      const outFile = outputPath ?? positionals[0] ?? "sample.stl";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes ASCII STL 3D surgical mesh sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "ply") {
      const bytes = buildSamplePlyBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.ply";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes Stanford PLY 3D surgical mesh sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "obj") {
      const bytes = buildSampleObjBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.obj";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes Wavefront OBJ 3D surgical mesh sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "trk") {
      const bytes = buildSampleTrkBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.trk";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes TrackVis (.trk) tractography sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "tck") {
      const bytes = buildSampleTckBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample.tck";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes MRtrix3 (.tck) streamline tractography sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "svs-pathology") {
      const bytes = buildSampleSvsBytes();
      const outFile = outputPath ?? positionals[0] ?? "sample-pathology.svs";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes Aperio SVS whole-slide pathology sample -> ${resolved}`,
      );
      return;
    }
    if (rawPreset === "dicomdir") {
      const bytes = buildSampleDicomDirBytes();
      const outFile = outputPath ?? positionals[0] ?? "DICOMDIR";
      const resolved = path.resolve(outFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, bytes);
      console.log(
        `Generated ${bytes.length} bytes DICOMDIR Media Storage Directory sample -> ${resolved}`,
      );
      return;
    }
    const preset: "ct-chest" | "ultrasound-burned" | "sr-report" =
      rawPreset === "ultrasound-burned" || rawPreset === "sr-report" ? rawPreset : "ct-chest";
    const bytes = buildSampleDicomBytes(preset);
    const outFile = outputPath ?? positionals[0] ?? `sample-${preset}.dcm`;
    const resolved = path.resolve(outFile);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, bytes);
    console.log(`Generated ${bytes.length} bytes DICOM Part 10 sample (${preset}) -> ${resolved}`);
    return;
  }

  if (command === "guard") {
    const sub = positionals[0] ?? "install";
    const cwd = process.cwd();
    if (sub === "status") {
      const status = getDicomGuardStatus(cwd);
      if (flags.json) console.log(JSON.stringify(status, null, 2));
      else {
        console.log(`dicomguard guard status (${status.cwd})`);
        console.log(`  git pre-commit hook : ${status.gitHookInstalled ? "installed" : "missing"}`);
        console.log(`  .mcp.json server    : ${status.mcpConfigured ? "configured" : "missing"}`);
      }
      return;
    }
    const res = installDicomGuards({
      cwd,
      profile,
      dryRun: Boolean(flags["dry-run"]),
      git: !flags["no-git"],
      mcp: !flags["no-mcp"],
    });
    if (flags.json) console.log(JSON.stringify(res, null, 2));
    else {
      console.log(res.dryRun ? "dicomguard guard (dry-run):" : "dicomguard guard installed:");
      console.log(`  git pre-commit hook : ${res.installedGitHook ? res.gitHookPath : "skipped"}`);
      console.log(
        `  .mcp.json server    : ${res.installedMcpConfig ? res.mcpConfigPath : "skipped"}`,
      );
    }
    return;
  }

  if (command === "inspect") {
    const file = positionals[0];
    if (!file) {
      console.error("Usage: dicomguard inspect <file.dcm>");
      process.exit(1);
    }
    const bytes = new Uint8Array(fs.readFileSync(path.resolve(file)));
    const info = inspectDicom(bytes);
    if (flags.json) {
      console.log(JSON.stringify(info, null, 2));
      return;
    }
    console.log(`\ndicomguard inspect: ${file}`);
    console.log(
      `  TransferSyntax: ${info.transferSyntaxUid} | Elements: ${info.elementCount} | Private: ${info.privateTagCount} | BurnedInRisk: ${info.burnedInRisk.riskLevel.toUpperCase()}`,
    );
    console.log(`  PixelData: ${info.pixelDataBytes} bytes (SHA-256 ${info.pixelDataSha256})`);
    for (const el of info.elements) {
      console.log(`  (${el.tag}) [${el.vr}] ${el.name.padEnd(32)} ${el.preview}`);
    }
    console.log();
    return;
  }

  if (command === "clean-dir") {
    const inputDir = positionals[0];
    if (!inputDir) {
      console.error(
        "Usage: dicomguard clean-dir <input-dir> [-o <output-dir>] [--profile basic|retain-dates-shifted|retain-device] [--vault <vault.json>] [--vault-out <vault.json>] [--json] [--no-tip]",
      );
      process.exit(1);
    }
    const absIn = path.resolve(inputDir);
    const absOut = path.resolve(outputPath ?? `${absIn}-safe`);
    const filePaths = collectDicomFiles(absIn);
    if (filePaths.length === 0) {
      console.error(`No DICOM files found in ${inputDir}`);
      process.exit(1);
    }
    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;
    const slices = filePaths.map((absFile) => ({
      name: path.relative(absIn, absFile) || path.basename(absFile),
      bytes: new Uint8Array(fs.readFileSync(absFile)),
    }));
    const seriesRes = deidentifyDicomSeries(slices, {
      profile,
      keepPrivate,
      secret,
      vault: seedVault,
    });

    for (const slice of seriesRes.slices) {
      const targetFile = path.join(absOut, slice.name);
      fs.mkdirSync(path.dirname(targetFile), { recursive: true });
      fs.writeFileSync(targetFile, slice.bytes);
    }
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(seriesRes.vault, null, 2)}\n`);
    }

    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            profile: seriesRes.profile,
            inputDir: absIn,
            outputDir: absOut,
            sliceCount: seriesRes.sliceCount,
            allPixelDataIntact: seriesRes.allPixelDataIntact,
            totalRemovedTags: seriesRes.totalRemovedTags,
            totalModifiedTags: seriesRes.totalModifiedTags,
            totalRemappedUids: seriesRes.totalRemappedUids,
            slices: seriesRes.slices.map(({ bytes: _b, vault: _v, ...meta }) => meta),
            vault: seriesRes.vault,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard clean-dir: slices=${seriesRes.sliceCount}, modified=${seriesRes.totalModifiedTags}, removed=${seriesRes.totalRemovedTags}, remappedUIDs=${seriesRes.totalRemappedUids}, allPixelDataIntact=${seriesRes.allPixelDataIntact} -> ${absOut}`,
      );
      if (process.stdout.isTTY && !flags["no-tip"] && !process.env.CI) {
        console.log(
          "Tip: Find dicomguard useful? Star it at https://github.com/tranhoangtu-it/dicomguard (--no-tip to hide)",
        );
      }
    }
    return;
  }

  if (command === "dicomweb") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard dicomweb <file.json> [--scan-only] [-o <out.json>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--vault <vault.json>] [--vault-out <vault.json>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawJson = fs.readFileSync(abs, "utf-8");
    const profile = (flags.profile as DicomProfile) ?? "basic";
    const keepPrivate = Boolean(flags["keep-private"]);

    if (flags["scan-only"]) {
      const scanRes = scanDicomWebJson(rawJson, { profile, keepPrivate });
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;
    const res = deidentifyDicomWebJson(rawJson, {
      profile,
      secret: typeof flags.secret === "string" ? flags.secret : undefined,
      keepPrivate,
      vault: seedVault,
    });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.json$/i, "")}.safe.json`;
    writeTextOut(outPath, `${res.output}\n`);
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(res.vault, null, 2)}\n`);
    }
    if (flags.json) {
      console.log(
        JSON.stringify(
          { ...res, data: undefined, output: undefined, outputPath: outPath },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard dicomweb: datasets=${res.datasetCount}, score=${res.scoreBefore}->${res.scoreAfter}, modified=${res.modifiedTags}, removed=${res.removedTags}, remappedUIDs=${res.remappedUids} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "nifti") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard nifti <file.nii> [--scan-only] [-o <out.nii>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanNifti1(bytes);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyNifti1(bytes);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.nii$/i, "")}.safe.nii`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectNifti1(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard nifti: score=${res.scoreBefore}->${res.scoreAfter}, clearedExtensions=${res.clearedExtensions}, voxelPayloadPreserved=${res.voxelPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "nrrd") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard nrrd <file.nrrd> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--vault <vault.json>] [--vault-out <vault.json>] [-o <out.nrrd>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanNrrd(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;
    const res = deidentifyNrrd(bytes, { profile, secret, vault: seedVault });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.(nrrd|nhdr)$/i, "")}.safe.nrrd`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(res.vault, null, 2)}\n`);
    }
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectNrrd(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard nrrd: score=${res.scoreBefore}->${res.scoreAfter}, remappedUIDs=${res.remappedUids}, voxelPayloadPreserved=${res.voxelPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "mhd") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard mhd <file.mhd|file.mha> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--vault <vault.json>] [--vault-out <vault.json>] [-o <out.mha>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanMetaImage(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;
    const res = deidentifyMetaImage(bytes, { profile, secret, vault: seedVault });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.(mhd|mha)$/i, "")}.safe.mha`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(res.vault, null, 2)}\n`);
    }
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectMetaImage(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard mhd: score=${res.scoreBefore}->${res.scoreAfter}, remappedUIDs=${res.remappedUids}, voxelPayloadPreserved=${res.voxelPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "mgh") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard mgh <file.mgh> [--scan-only] [--strip-scan-params] [-o <out.mgh>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanMgh(bytes);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyMgh(bytes, {
      keepScanParams: !flags["strip-scan-params"],
    });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.mgh$/i, "")}.safe.mgh`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectMgh(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard mgh: score=${res.scoreBefore}->${res.scoreAfter}, strippedProvenance=${res.strippedProvenanceBytes}B, voxelPayloadPreserved=${res.voxelPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "bids") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard bids <file.json> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--vault <vault.json>] [--vault-out <vault.json>] [-o <out.json>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawJson = fs.readFileSync(abs, "utf-8");

    if (flags["scan-only"]) {
      const scanRes = scanBidsSidecar(rawJson, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;
    const res = deidentifyBidsSidecar(rawJson, { profile, secret, vault: seedVault });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.json$/i, "")}.safe.json`;
    writeTextOut(outPath, `${res.output}\n`);
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(res.vault, null, 2)}\n`);
    }
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            data: undefined,
            output: undefined,
            outputPath: outPath,
            header: inspectBidsSidecar(res.output),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard bids: modality=${res.modality}, score=${res.scoreBefore}->${res.scoreAfter}, removedKeys=${res.removedKeys}, remappedUIDs=${res.remappedUids} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "gifti") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard gifti <file.gii> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--vault <vault.json>] [--vault-out <vault.json>] [-o <out.gii>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawXml = fs.readFileSync(abs, "utf-8");

    if (flags["scan-only"]) {
      const scanRes = scanGifti(rawXml, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;
    const res = deidentifyGifti(rawXml, { profile, secret, vault: seedVault });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.gii$/i, "")}.safe.gii`;
    writeTextOut(outPath, `${res.outputText}\n`);
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(res.vault, null, 2)}\n`);
    }
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputText: undefined,
            outputPath: outPath,
            header: inspectGifti(res.outputText),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard gifti: score=${res.scoreBefore}->${res.scoreAfter}, meshPayloadPreserved=${res.meshPayloadPreserved}, remappedUIDs=${res.remappedUids} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "edf") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard edf <file.edf> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [-o <out.edf>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawBytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanEdf(rawBytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyEdf(rawBytes, { profile, secret });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.(edf|bdf)$/i, "")}.safe.edf`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectEdf(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard edf: format=${res.format}, score=${res.scoreBefore}->${res.scoreAfter}, signalPayloadPreserved=${res.signalPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "svs") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard svs <file.svs> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [-o <out.svs>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawBytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanSvsTiff(rawBytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifySvsTiff(rawBytes, { profile, secret });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs.replace(/\.(svs|ome\.tiff?|tiff?)$/i, "")}.safe.svs`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectSvsTiff(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard svs: variant=${res.variant}, score=${res.scoreBefore}->${res.scoreAfter}, pixelPayloadPreserved=${res.pixelPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "dicomdir") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard dicomdir <DICOMDIR> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--keep-private] [-o <DICOMDIR.safe>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawBytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanDicomDir(rawBytes, { file: abs, profile, keepPrivate });
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyDicomDir(rawBytes, { profile, secret, keepPrivate });
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${abs}.safe`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectDicomDir(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard dicomdir: records=${res.headerAfter.recordCount}, score=${res.scoreBefore}->${res.scoreAfter}, structurePreserved=${res.directoryStructurePreserved}, refsPreserved=${res.referencedFileIdsPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "brainvision") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard brainvision <file.vhdr|file.vmrk> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [-o <file.safe.vhdr>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawText = fs.readFileSync(abs, "utf-8");

    if (flags["scan-only"]) {
      const scanRes = scanBrainVision(rawText, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyBrainVision(rawText, { profile, secret });
    const ext = path.extname(abs) || ".vhdr";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    writeTextOut(outPath, `${res.outputText}\n`);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputText: undefined,
            outputPath: outPath,
            header: inspectBrainVision(res.outputText),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard brainvision: format=${res.headerAfter.format}, channels=${res.headerAfter.channelCount}, score=${res.scoreBefore}->${res.scoreAfter} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "wfdb") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard wfdb <file.hea> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [-o <file.safe.hea>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawText = fs.readFileSync(abs, "utf-8");

    if (flags["scan-only"]) {
      const scanRes = scanWfdb(rawText, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyWfdb(rawText, { profile, secret });
    const ext = path.extname(abs) || ".hea";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    writeTextOut(outPath, `${res.outputText}\n`);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputText: undefined,
            outputPath: outPath,
            header: inspectWfdb(res.outputText),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard wfdb: record=${res.headerAfter.recordName}, signals=${res.headerAfter.numSignals}, fs=${res.headerAfter.samplingFrequencyHz}Hz, score=${res.scoreBefore}->${res.scoreAfter} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "omexml") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard omexml <file.ome.xml> [--scan-only] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [-o <file.safe.ome.xml>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const rawXml = fs.readFileSync(abs, "utf-8");

    if (flags["scan-only"]) {
      const scanRes = scanOmeXml(rawXml, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyOmeXml(rawXml, { profile, secret });
    const ext = path.extname(abs) || ".xml";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    writeTextOut(outPath, `${res.outputText}\n`);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputText: undefined,
            outputPath: outPath,
            header: inspectOmeXml(res.outputText),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard omexml: images=${res.headerAfter.imageCount}, dims=${res.headerAfter.sizeX}x${res.headerAfter.sizeY}x${res.headerAfter.sizeZ}, score=${res.scoreBefore}->${res.scoreAfter} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "analyze") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard analyze <file.hdr> [--scan-only] [-o <file.safe.hdr>] [--write] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanAnalyze75(bytes);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyAnalyze75(bytes);
    const ext = path.extname(abs) || ".hdr";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectAnalyze75(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectAnalyze75(res.outputBytes);
      console.log(
        `dicomguard analyze: dim=${hdr.dim.slice(1, 4).join("x")}, score=${res.scoreBefore}->${res.scoreAfter}, voxelPreserved=${res.voxelPayloadPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "afni") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard afni <file.HEAD> [--scan-only] [-o <file.safe.HEAD>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanAfniHead(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyAfniHead(bytes, { profile, secret });
    const ext = path.extname(abs) || ".HEAD";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    writeTextOut(outPath, res.outputText);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputText: undefined,
            outputPath: outPath,
            header: inspectAfniHead(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectAfniHead(res.outputBytes);
      console.log(
        `dicomguard afni: dim=${hdr.dimensions.join("x")}, score=${res.scoreBefore}->${res.scoreAfter}, geometryPreserved=${res.geometryPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "interfile") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard interfile <file.hdr> [--scan-only] [-o <file.safe.hdr>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanInterfile(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyInterfile(bytes, { profile, secret });
    const ext = path.extname(abs) || ".hdr";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    writeTextOut(outPath, res.outputText);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputText: undefined,
            outputPath: outPath,
            header: inspectInterfile(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectInterfile(res.outputBytes);
      console.log(
        `dicomguard interfile: matrix=${hdr.matrixSizes.join("x")}, score=${res.scoreBefore}->${res.scoreAfter}, geometryPreserved=${res.geometryPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "parrec") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard parrec <file.PAR> [--scan-only] [-o <file.safe.PAR>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanParRec(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyParRec(bytes, { profile, secret });
    const ext = path.extname(abs) || ".PAR";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    writeTextOut(outPath, res.outputText);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputText: undefined,
            outputPath: outPath,
            header: inspectParRec(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectParRec(res.outputBytes);
      console.log(
        `dicomguard parrec: slices=${hdr.maxSlices ?? 0}, rows=${hdr.imageRowCount}, score=${res.scoreBefore}->${res.scoreAfter}, geometryPreserved=${res.geometryPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "mrtrix") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard mrtrix <file.mif> [--scan-only] [-o <file.safe.mif>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanMrtrix(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyMrtrix(bytes, { profile, secret });
    const ext = path.extname(abs) || ".mif";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectMrtrix(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectMrtrix(res.outputBytes);
      console.log(
        `dicomguard mrtrix: dim=${hdr.dimensions.join("x")}, score=${res.scoreBefore}->${res.scoreAfter}, voxelsPreserved=${res.voxelsPreserved}, offset=${hdr.voxelOffset} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "fdf") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard fdf <file.fdf> [--scan-only] [-o <file.safe.fdf>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanFdf(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyFdf(bytes, { profile, secret });
    const ext = path.extname(abs) || ".fdf";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectFdf(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectFdf(res.outputBytes);
      console.log(
        `dicomguard fdf: matrix=${hdr.matrix.join("x")}, score=${res.scoreBefore}->${res.scoreAfter}, voxelsPreserved=${res.voxelsPreserved}, offset=${hdr.voxelOffset} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "rda") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard rda <file.rda> [--scan-only] [-o <file.safe.rda>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanRda(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyRda(bytes, { profile, secret });
    const ext = path.extname(abs) || ".rda";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectRda(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectRda(res.outputBytes);
      console.log(
        `dicomguard rda: nucleus=${hdr.nucleus}, vectorSize=${hdr.vectorSize}, score=${res.scoreBefore}->${res.scoreAfter}, fidPreserved=${res.fidPreserved}, offset=${hdr.fidOffset} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "bruker") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard bruker <subject|acqp|visu_pars> [--scan-only] [-o <file.safe>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanBruker(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyBruker(bytes, { profile, secret });
    const ext = path.extname(abs);
    const stem = ext ? abs.slice(0, abs.length - ext.length) : abs;
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectBruker(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectBruker(res.outputBytes);
      console.log(
        `dicomguard bruker: matrix=${hdr.matrix.join("x")}, score=${res.scoreBefore}->${res.scoreAfter}, physicsPreserved=${res.physicsPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "aecg") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard aecg <file.aecg.xml> [--scan-only] [-o <file.safe.xml>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanAecg(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyAecg(bytes, { profile, secret });
    const ext = path.extname(abs) || ".xml";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectAecg(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectAecg(res.outputBytes);
      console.log(
        `dicomguard aecg: leads=${hdr.leadCodes.length}, digits=${hdr.digitsCount}, score=${res.scoreBefore}->${res.scoreAfter}, waveformPreserved=${res.waveformPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "ishne") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard ishne <file.ecg> [--scan-only] [-o <file.safe.ecg>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanIshne(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyIshne(bytes, { profile, secret });
    const ext = path.extname(abs) || ".ecg";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectIshne(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectIshne(res.outputBytes);
      console.log(
        `dicomguard ishne: leads=${hdr.nbLeads}, rate=${hdr.samplingRateHz}Hz, crcValid=${hdr.headerCrcValid}, score=${res.scoreBefore}->${res.scoreAfter}, waveformPreserved=${res.waveformPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "vtk") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard vtk <file.vtk> [--scan-only] [-o <file.safe.vtk>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanVtk(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyVtk(bytes, { profile, secret });
    const ext = path.extname(abs) || ".vtk";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectVtk(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectVtk(res.outputBytes);
      console.log(
        `dicomguard vtk: dataset=${hdr.datasetType}, points=${hdr.pointsCount}, score=${res.scoreBefore}->${res.scoreAfter}, geometryPreserved=${res.geometryPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "stl") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard stl <file.stl> [--scan-only] [-o <file.safe.stl>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanStl(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyStl(bytes, { profile, secret });
    const ext = path.extname(abs) || ".stl";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectStl(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectStl(res.outputBytes);
      console.log(
        `dicomguard stl: encoding=${hdr.encoding}, triangles=${hdr.triangleCount}, score=${res.scoreBefore}->${res.scoreAfter}, meshPreserved=${res.meshPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "ply") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard ply <file.ply> [--scan-only] [-o <file.safe.ply>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanPly(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyPly(bytes, { profile, secret });
    const ext = path.extname(abs) || ".ply";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectPly(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectPly(res.outputBytes);
      console.log(
        `dicomguard ply: vertices=${hdr.vertexCount}, faces=${hdr.faceCount}, score=${res.scoreBefore}->${res.scoreAfter}, meshPreserved=${res.meshPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "obj") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard obj <file.obj> [--scan-only] [-o <file.safe.obj>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanObjBytes(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyObjBytes(bytes, { profile, secret });
    const ext = path.extname(abs) || ".obj";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectObjBytes(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectObjBytes(res.outputBytes);
      console.log(
        `dicomguard obj: vertices=${hdr.vertexCount}, faces=${hdr.faceCount}, score=${res.scoreBefore}->${res.scoreAfter}, meshPreserved=${res.meshPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "trk") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard trk <file.trk> [--scan-only] [-o <file.safe.trk>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanTrkBytes(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyTrkBytes(bytes, { profile, secret });
    const ext = path.extname(abs) || ".trk";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectTrkBytes(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectTrkBytes(res.outputBytes);
      console.log(
        `dicomguard trk: dim=${hdr.dim.join("x")}, streamlines=${hdr.nCount}, score=${res.scoreBefore}->${res.scoreAfter}, preserved=${res.streamlinesPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "tck") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard tck <file.tck> [--scan-only] [-o <file.safe.tck>] [--write] [--profile basic|retain-dates-shifted|retain-device] [--secret <key>] [--json]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));

    if (flags["scan-only"]) {
      const scanRes = scanTck(bytes, profile);
      console.log(JSON.stringify(scanRes, null, 2));
      if (scanRes.findings.length > 0) process.exitCode = 1;
      return;
    }

    const res = deidentifyTck(bytes, { profile, secret });
    const ext = path.extname(abs) || ".tck";
    const stem = abs.slice(0, abs.length - ext.length);
    const outPath = flags.write
      ? abs
      : typeof flags.output === "string"
        ? path.resolve(flags.output)
        : `${stem}.safe${ext}`;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, res.outputBytes);
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            outputBytes: undefined,
            outputPath: outPath,
            header: inspectTck(res.outputBytes),
          },
          null,
          2,
        ),
      );
    } else {
      const hdr = inspectTck(res.outputBytes);
      console.log(
        `dicomguard tck: datatype=${hdr.datatype}, count=${hdr.count}, score=${res.scoreBefore}->${res.scoreAfter}, preserved=${res.streamlinesPreserved} -> ${outPath}`,
      );
    }
    return;
  }

  if (command === "clean") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: dicomguard clean <file.dcm> [-o <out.dcm>] [--write] [--profile basic|retain-dates-shifted|retain-device]",
      );
      process.exit(1);
    }
    const abs = path.resolve(file);
    const bytes = new Uint8Array(fs.readFileSync(abs));
    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as UidVaultData)
        : undefined;

    const res = deidentifyDicom(bytes, { profile, keepPrivate, secret, vault: seedVault });
    if (typeof flags["vault-out"] === "string") {
      writeTextOut(flags["vault-out"], `${JSON.stringify(res.vault, null, 2)}\n`);
    }
    if (flags.write && res.changed) {
      fs.writeFileSync(`${abs}.dicomguard.bak`, bytes);
      fs.writeFileSync(abs, res.bytes);
    }
    const targetOut =
      outputPath ?? (flags.write ? undefined : `${abs.replace(/\.dcm$/i, "")}.safe.dcm`);
    if (targetOut) {
      const resolvedOut = path.resolve(targetOut);
      fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
      fs.writeFileSync(resolvedOut, res.bytes);
    }
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            ...res,
            bytes: undefined,
            outputFile: targetOut ?? (flags.write ? abs : undefined),
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `dicomguard clean: modified=${res.modifiedTags}, removed=${res.removedTags}, remappedUIDs=${res.remappedUids}, pixelDataIntact=${res.pixelDataIntact} -> ${targetOut ?? abs}`,
      );
    }
    return;
  }

  // Default: scan
  const cwd = process.cwd();
  const targets = positionals.length > 0 ? positionals : ["."];
  const filePaths = flags.staged
    ? collectStagedDicomFiles(cwd)
    : targets.flatMap(collectDicomFiles);
  const fileResults: DicomFileScanResult[] = filePaths.map((abs) => {
    const raw = new Uint8Array(fs.readFileSync(abs));
    return scanDicom(raw, {
      file: path.relative(cwd, abs) || path.basename(abs),
      profile,
      keepPrivate,
    });
  });

  const report = buildMultiDicomReport(APP_VERSION, fileResults, profile);
  let rendered: string;
  if (flags.sarif) {
    rendered = formatDicomScanSarif(report, DICOM_CONFIDENTIALITY_RULES);
  } else if (flags.json) {
    rendered = formatDicomScanJson(report);
  } else if (flags.markdown) {
    rendered = formatDicomScanMarkdown(report, { summaryOnly: Boolean(flags["summary-only"]) });
  } else if (flags.junit) {
    rendered = formatDicomScanJunit(report);
  } else if (flags.badge) {
    rendered = formatDicomBadgeMarkdown(report.score, report.profile);
  } else {
    const header = `dicomguard v${report.version} | Profile: ${report.profile} | Files: ${report.filesScanned} | Score: ${report.score}/100 (${report.grade}) | Findings: ${report.totalFindings}`;
    const rows = report.files.flatMap((fr) =>
      fr.findings.map(
        (f) =>
          `  [${f.severity.toUpperCase()}] ${fr.file} (${f.tag}) ${f.tagName} [${f.action}] (${f.maskedValue}) — ${f.regulationRef}`,
      ),
    );
    rendered = [header, ...rows, ""].join("\n");
  }

  const finalOut = rendered.endsWith("\n") ? rendered : `${rendered}\n`;
  if (outputPath) writeTextOut(outputPath, finalOut);
  else process.stdout.write(finalOut);

  const failOn = typeof flags["fail-on"] === "string" ? (flags["fail-on"] as Severity) : undefined;
  if (failOn && SEVERITY_ORDER[failOn]) {
    const minLevel = SEVERITY_ORDER[failOn];
    if (
      report.files.some((fr) => fr.findings.some((f) => SEVERITY_ORDER[f.severity] >= minLevel))
    ) {
      process.exit(1);
    }
  }

  const minScoreRaw =
    typeof flags["min-score"] === "string" ? Number(flags["min-score"]) : undefined;
  if (minScoreRaw !== undefined && Number.isFinite(minScoreRaw) && report.score < minScoreRaw) {
    process.exit(1);
  }
}

main();
