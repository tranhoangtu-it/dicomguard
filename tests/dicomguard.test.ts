import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { getDicomGuardStatus, installDicomGuards } from "../src/guard.js";
import {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  base64ToBytes,
  buildMultiDicomReport,
  buildSampleAecgBytes,
  buildSampleAecgText,
  buildSampleAfniHeadBytes,
  buildSampleAfniHeadText,
  buildSampleAnalyze75Bytes,
  buildSampleBidsSidecarJson,
  buildSampleBrainVisionText,
  buildSampleBrukerBytes,
  buildSampleBrukerText,
  buildSampleDicomBytes,
  buildSampleDicomDirBytes,
  buildSampleEdfBytes,
  buildSampleEncapsulatedDicomBytes,
  buildSampleFdfBytes,
  buildSampleFdfText,
  buildSampleGifti,
  buildSampleInterfileBytes,
  buildSampleInterfileText,
  buildSampleIshneBytes,
  buildSampleMetaImageBytes,
  buildSampleMghBytes,
  buildSampleMrtrixBytes,
  buildSampleMrtrixText,
  buildSampleNifti1Bytes,
  buildSampleNrrdBytes,
  buildSampleObjBytes,
  buildSampleObjText,
  buildSampleOmeXmlText,
  buildSampleParRecBytes,
  buildSampleParRecText,
  buildSamplePlyBytes,
  buildSamplePlyText,
  buildSampleRdaBytes,
  buildSampleRdaText,
  buildSampleSequenceDicomBytes,
  buildSampleStlBytes,
  buildSampleStlText,
  buildSampleSvsBytes,
  buildSampleTckBytes,
  buildSampleTckText,
  buildSampleTrkBytes,
  buildSampleVtkBytes,
  buildSampleVtkText,
  buildSampleWfdbText,
  bytesToBase64,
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
  deriveDicomUid,
  formatDicomBadgeMarkdown,
  formatDicomScanJson,
  formatDicomScanJunit,
  formatDicomScanMarkdown,
  formatDicomScanSarif,
  handleMcpRequest,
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
  isAecgBytes,
  isAecgText,
  isAfniHeadBytes,
  isAfniHeadText,
  isAnalyze75Bytes,
  isAsciiStlText,
  isBidsSidecarJson,
  isBrainVisionText,
  isBrukerBytes,
  isBrukerText,
  isDicomDirBytes,
  isDicomWebJson,
  isEdfBytes,
  isFdfBytes,
  isFdfText,
  isGiftiText,
  isInterfileBytes,
  isInterfileText,
  isIshneBytes,
  isMetaImageBytes,
  isMghBytes,
  isMrtrixBytes,
  isMrtrixText,
  isNifti1Bytes,
  isNrrdBytes,
  isObjBytes,
  isObjText,
  isOmeXmlText,
  isParRecBytes,
  isParRecText,
  isPlyBytes,
  isPlyText,
  isRdaBytes,
  isRdaText,
  isStlBytes,
  isSvsTiffBytes,
  isTckBytes,
  isTckText,
  isTrkBytes,
  isVtkBytes,
  isVtkText,
  isWfdbText,
  parseDicomPart10,
  parseSequenceItems,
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
  sha256HexBytes,
  toDicomWebJson,
  verifyUidVault,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0, tempDirs.length)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("dicomguard binary Part 10 parser & NEMA PS3.15 engine", () => {
  it("keeps browser entrypoint 100% free of node built-in imports", () => {
    const browserSrc = fs.readFileSync(path.resolve("src/browser.ts"), "utf-8");
    const indexSrc = fs.readFileSync(path.resolve("src/index.ts"), "utf-8");
    expect(browserSrc).not.toMatch(/from\s+["']node:/);
    expect(indexSrc).not.toMatch(/from\s+["']node:/);
    expect(DICOM_CONFIDENTIALITY_RULES.length).toBeGreaterThanOrEqual(55);
  });

  it("parses synthetic CT Part 10 bytes with valid Group 0002 length and PixelData SHA-256", () => {
    const raw = buildSampleDicomBytes("ct-chest");
    const info = inspectDicom(raw);
    expect(info.transferSyntaxUid).toBe("1.2.840.10008.1.2.1");
    expect(info.pixelDataBytes).toBe(512);
    expect(info.privateTagCount).toBe(2);
    expect(info.patientIdentityRemoved).toBe(false);
    expect(info.burnedInRisk.riskLevel).toBe("none");

    const parsed = parseDicomPart10(raw);
    const groupLenEl = parsed.elements.find((el) => el.tag === "0002,0000");
    expect(groupLenEl).toBeDefined();
    const lenVal = new DataView(
      groupLenEl?.rawValue.buffer ?? new ArrayBuffer(4),
      groupLenEl?.rawValue.byteOffset ?? 0,
      4,
    ).getUint32(0, true);
    expect(lenVal).toBeGreaterThan(60);
  });

  it("anonymizes CT study per NEMA PS3.15 basic profile while preserving PixelData byte-for-byte", () => {
    const raw = buildSampleDicomBytes("ct-chest");
    const before = scanDicom(raw, { file: "ct.dcm", profile: "basic" });
    expect(before.score).toBe(0);
    expect(before.findings.some((f) => f.tag === "0010,0010")).toBe(true);
    expect(before.findings.some((f) => f.isPrivate)).toBe(true);

    const result = deidentifyDicom(raw, { profile: "basic", secret: "radiology-secret" });
    expect(result.pixelDataIntact).toBe(true);
    expect(result.pixelDataBytesBefore).toBe(512);
    expect(result.pixelDataSha256Before).toBe(result.pixelDataSha256After);
    expect(result.remappedUids).toBeGreaterThanOrEqual(3);
    expect(verifyUidVault(result.vault, "radiology-secret")).toBe(true);
    expect(verifyUidVault(result.vault, "wrong-secret")).toBe(false);

    const after = scanDicom(result.bytes, { file: "ct.safe.dcm", profile: "basic" });
    expect(after.patientIdentityRemoved).toBe(true);
    expect(after.findings).toEqual([]);
    expect(after.score).toBe(100);
    expect(after.grade).toBe("A+");

    const afterInspect = inspectDicom(result.bytes);
    expect(afterInspect.privateTagCount).toBe(0);
    const sopEl = afterInspect.elements.find((e) => e.tag === "0008,0018");
    const metaSopEl = afterInspect.elements.find((e) => e.tag === "0002,0003");
    expect(sopEl?.preview).toMatch(/^2\.25\.\d+$/);
    expect(metaSopEl?.preview).toBe(sopEl?.preview);
  });

  it("derives deterministic NEMA 2.25 UIDs across slices sharing a StudyInstanceUID", () => {
    const uid1 = deriveDicomUid("1.2.826.0.1.3680043.8.498.1000", "study-key");
    const uid2 = deriveDicomUid("1.2.826.0.1.3680043.8.498.1000", "study-key");
    const uid3 = deriveDicomUid("1.2.826.0.1.3680043.8.498.1002", "study-key");
    expect(uid1).toBe(uid2);
    expect(uid1).not.toBe(uid3);
    expect(uid1.length).toBeLessThanOrEqual(64);
    expect(uid1).toMatch(/^2\.25\.[1-9]\d*$/);
  });

  it("anonymizes multi-slice CT series with shared StudyInstanceUID/SeriesInstanceUID and distinct SOPInstanceUIDs", () => {
    const studyUid = "1.2.826.0.1.3680043.8.498.5000";
    const seriesUid = "1.2.826.0.1.3680043.8.498.5002";
    const slices = [1, 2, 3].map((n) => ({
      name: `slice-0${n}.dcm`,
      bytes: buildSampleDicomBytes("ct-chest", {
        studyUid,
        seriesUid,
        sopUid: `1.2.826.0.1.3680043.8.498.501${n}`,
        instanceNumber: String(n),
      }),
    }));

    const seriesRes = deidentifyDicomSeries(slices, {
      profile: "basic",
      secret: "series-secret",
    });
    expect(seriesRes.sliceCount).toBe(3);
    expect(seriesRes.allPixelDataIntact).toBe(true);
    expect(verifyUidVault(seriesRes.vault, "series-secret")).toBe(true);

    const studyIds = new Set<string>();
    const seriesIds = new Set<string>();
    const sopIds = new Set<string>();

    for (const s of seriesRes.slices) {
      const inspected = inspectDicom(s.bytes);
      const st = inspected.elements.find((e) => e.tag === "0020,000D")?.preview ?? "";
      const sr = inspected.elements.find((e) => e.tag === "0020,000E")?.preview ?? "";
      const sop = inspected.elements.find((e) => e.tag === "0008,0018")?.preview ?? "";
      const metaSop = inspected.elements.find((e) => e.tag === "0002,0003")?.preview ?? "";
      expect(st).toMatch(/^2\.25\.\d+$/);
      expect(metaSop).toBe(sop);
      studyIds.add(st);
      seriesIds.add(sr);
      sopIds.add(sop);

      const post = scanDicom(s.bytes, { file: s.name, profile: "basic" });
      expect(post.findings).toEqual([]);
      expect(post.score).toBe(100);
      expect(post.grade).toBe("A+");
    }

    expect(studyIds.size).toBe(1);
    expect(seriesIds.size).toBe(1);
    expect(sopIds.size).toBe(3);
  });

  it("preserves encapsulated JPEG Lossless PixelData byte-for-byte past embedded FFFE,E0DD trap bytes", () => {
    const enc = buildSampleEncapsulatedDicomBytes();
    const info = inspectDicom(enc);
    expect(info.transferSyntaxUid).toBe("1.2.840.10008.1.2.4.70");
    expect(info.pixelDataBytes).toBe(42);
    expect(info.privateTagCount).toBe(2);

    const res = deidentifyDicom(enc, { profile: "basic", secret: "encap-secret" });
    expect(res.pixelDataIntact).toBe(true);
    expect(res.pixelDataBytesBefore).toBe(42);
    expect(res.pixelDataBytesAfter).toBe(42);
    expect(res.pixelDataSha256After).toBe(res.pixelDataSha256Before);

    const postScan = scanDicom(res.bytes, { file: "encap.safe.dcm", profile: "basic" });
    expect(postScan.findings).toEqual([]);
    expect(postScan.score).toBe(100);
    expect(postScan.grade).toBe("A+");
  });

  it("supports retain-dates-shifted and retain-device profiles cleanly", () => {
    const raw = buildSampleDicomBytes("ct-chest");
    const shifted = deidentifyDicom(raw, {
      profile: "retain-dates-shifted",
      secret: "shift-key",
    });
    const inspected = inspectDicom(shifted.bytes);
    const dob = inspected.elements.find((e) => e.tag === "0010,0030")?.preview;
    expect(dob).toMatch(/^\d{8}$/);
    expect(dob).not.toBe("19790824");
    expect(Object.keys(shifted.vault.dateShifts).length).toBe(1);

    const deviceKept = deidentifyDicom(raw, { profile: "retain-device", keepPrivate: true });
    const devInspect = inspectDicom(deviceKept.bytes);
    expect(devInspect.elements.some((e) => e.tag === "0018,1000")).toBe(true);
    expect(devInspect.privateTagCount).toBe(2);
  });

  it("detects high burned-in pixel PHI risk on ultrasound secondary capture studies", () => {
    const usBytes = buildSampleDicomBytes("ultrasound-burned");
    const report = scanDicom(usBytes, { file: "us-screen.dcm" });
    expect(report.burnedInRisk.riskLevel).toBe("high");
    expect(report.burnedInRisk.modality).toBe("US");
    expect(report.findings.some((f) => f.tag === "0028,0301")).toBe(true);
  });
});

describe("dicomguard reporters, MCP JSON-RPC 2.0, guard hooks & CLI E2E", () => {
  it("formats JSON, SARIF 2.1.0, Markdown, JUnit XML & badge cleanly", () => {
    const scanRes = scanDicom(buildSampleDicomBytes("ct-chest"), { file: "pacs/ct|01.dcm" });
    const report = buildMultiDicomReport(APP_VERSION, [scanRes], "basic");

    const jsonText = formatDicomScanJson(report);
    expect(jsonText).not.toContain("Carter^Elena^M");

    const sarif = JSON.parse(formatDicomScanSarif(report, DICOM_CONFIDENTIALITY_RULES)) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("dicomguard");
    expect(sarif.runs[0]?.results.length).toBe(scanRes.findings.length);

    const md = formatDicomScanMarkdown(report);
    expect(md).toContain("pacs/ct\\|01.dcm");
    const mdSummary = formatDicomScanMarkdown(report, { summaryOnly: true });
    expect(mdSummary).not.toContain("| File | Tag |");

    const junit = formatDicomScanJunit(report);
    expect(junit).toContain('<testsuite name="dicomguard" tests="1" failures="1"');

    expect(formatDicomBadgeMarkdown(100, "basic")).toContain("DICOM_PS3.15-100%2F100_basic-10B981");
  });

  it("handles MCP JSON-RPC initialize, tools/list, and Base64 DICOM workflows", () => {
    const init = handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
    expect((init?.result as { serverInfo: { version: string } }).serverInfo.version).toBe(
      APP_VERSION,
    );

    const list = handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const names = (list?.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
    expect(names).toEqual([
      "dicomguard_inspect",
      "dicomguard_scan",
      "dicomguard_deidentify_base64",
      "dicomguard_burned_in_risk",
      "dicomguard_list_tags",
      "dicomguard_dicomweb",
      "dicomguard_nifti",
      "dicomguard_nrrd",
      "dicomguard_mhd",
      "dicomguard_bids",
      "dicomguard_mgh",
      "dicomguard_gifti",
      "dicomguard_edf",
      "dicomguard_svs",
      "dicomguard_dicomdir",
      "dicomguard_brainvision",
      "dicomguard_wfdb",
      "dicomguard_omexml",
      "dicomguard_analyze",
      "dicomguard_afni",
      "dicomguard_interfile",
      "dicomguard_parrec",
      "dicomguard_mrtrix",
      "dicomguard_fdf",
      "dicomguard_rda",
      "dicomguard_bruker",
      "dicomguard_aecg",
      "dicomguard_ishne",
      "dicomguard_vtk",
      "dicomguard_stl",
      "dicomguard_ply",
      "dicomguard_obj",
      "dicomguard_trk",
      "dicomguard_tck",
    ]);

    const b64 = bytesToBase64(buildSampleDicomBytes("ct-chest"));
    const deidResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "dicomguard_deidentify_base64", arguments: { base64: b64, secret: "mcp" } },
    });
    const parsed = JSON.parse(
      (deidResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { pixelDataIntact: boolean; base64: string };
    expect(parsed.pixelDataIntact).toBe(true);
    expect(parsed.base64.length).toBeGreaterThan(100);
  });

  it("installs git pre-commit & .mcp.json guards and executes compiled dist/cli.cjs E2E", () => {
    const tmpDir = makeTempDir("dicomguard-e2e-");
    fs.mkdirSync(path.join(tmpDir, ".git", "hooks"), { recursive: true });

    const dry = installDicomGuards({ cwd: tmpDir, dryRun: true });
    expect(dry.installedGitHook).toBe(true);
    expect(fs.existsSync(path.join(tmpDir, ".mcp.json"))).toBe(false);

    installDicomGuards({ cwd: tmpDir });
    const status = getDicomGuardStatus(tmpDir);
    expect(status.gitHookInstalled).toBe(true);
    expect(status.mcpConfigured).toBe(true);

    const cliPath = path.resolve("dist/cli.cjs");
    const ver = execFileSync(process.execPath, [cliPath, "--version"], {
      encoding: "utf-8",
    }).trim();
    expect(ver).toBe(APP_VERSION);

    const dcmPath = path.join(tmpDir, "ct.dcm");
    const safePath = path.join(tmpDir, "ct.safe.dcm");
    const vaultPath = path.join(tmpDir, "vault.json");
    const sarifPath = path.join(tmpDir, "scan.sarif");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "ct-chest", "-o", dcmPath]);
    expect(fs.existsSync(dcmPath)).toBe(true);

    execFileSync(process.execPath, [cliPath, "scan", dcmPath, "--sarif", "-o", sarifPath]);
    expect(JSON.parse(fs.readFileSync(sarifPath, "utf-8")).version).toBe("2.1.0");

    execFileSync(process.execPath, [
      cliPath,
      "clean",
      dcmPath,
      "--secret",
      "e2e",
      "--vault-out",
      vaultPath,
      "-o",
      safePath,
    ]);
    const cleanBadge = execFileSync(process.execPath, [cliPath, "scan", safePath, "--badge"], {
      encoding: "utf-8",
    });
    expect(cleanBadge).toContain("DICOM_PS3.15-100%2F100_basic-10B981");
    expect(sha256HexBytes(fs.readFileSync(vaultPath))).toHaveLength(64);

    const seriesInDir = path.join(tmpDir, "study-in", "series-1");
    const seriesOutDir = path.join(tmpDir, "study-out");
    const seriesVault = path.join(tmpDir, "study-vault.json");
    fs.mkdirSync(seriesInDir, { recursive: true });
    for (let i = 1; i <= 2; i++) {
      fs.writeFileSync(
        path.join(seriesInDir, `img-${i}.dcm`),
        buildSampleDicomBytes("ct-chest", {
          studyUid: "1.2.826.0.1.3680043.8.498.7100",
          seriesUid: "1.2.826.0.1.3680043.8.498.7102",
          sopUid: `1.2.826.0.1.3680043.8.498.711${i}`,
          instanceNumber: String(i),
        }),
      );
    }

    const cleanDirRes = JSON.parse(
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean-dir",
          path.join(tmpDir, "study-in"),
          "-o",
          seriesOutDir,
          "--secret",
          "dir-sec",
          "--vault-out",
          seriesVault,
          "--json",
        ],
        { encoding: "utf-8" },
      ),
    ) as { sliceCount: number; allPixelDataIntact: boolean };
    expect(cleanDirRes.sliceCount).toBe(2);
    expect(cleanDirRes.allPixelDataIntact).toBe(true);
    expect(fs.existsSync(path.join(seriesOutDir, "series-1", "img-1.dcm"))).toBe(true);
    expect(fs.existsSync(seriesVault)).toBe(true);
  });

  it("recursively scans and de-identifies nested PHI, private tags, and UIDs inside SQ sequences", () => {
    const seqDicom = buildSampleSequenceDicomBytes();
    const initialScan = scanDicom(seqDicom, { file: "nested-sq.dcm" });
    const nestedFindings = initialScan.findings.filter((f) => f.sequencePath === "0008,1115[0]");
    expect(nestedFindings.map((f) => f.tag)).toEqual(
      expect.arrayContaining(["0008,0050", "0008,0090", "0009,1001", "0020,000E"]),
    );

    const cleaned = deidentifyDicom(seqDicom, { secret: "sq-key" });
    expect(cleaned.changed).toBe(true);
    expect(cleaned.pixelDataIntact).toBe(true);

    const reparsed = parseDicomPart10(cleaned.bytes);
    const sqEl = reparsed.elements.find((el) => el.tag === "0008,1115");
    expect(sqEl).toBeDefined();
    const items = parseSequenceItems(sqEl?.rawValue ?? new Uint8Array(), false, true);
    expect(items).toHaveLength(1);
    const nestedTags = (items?.[0] ?? []).map((el) => el.tag);
    expect(nestedTags).not.toContain("0009,1001");

    const topSeriesUid = Buffer.from(
      reparsed.elements.find((el) => el.tag === "0020,000E")?.rawValue ?? [],
    )
      .toString("ascii")
      .replace(/[\s\0]+$/g, "");
    const nestedSeriesUid = Buffer.from(
      items?.[0]?.find((el) => el.tag === "0020,000E")?.rawValue ?? [],
    )
      .toString("ascii")
      .replace(/[\s\0]+$/g, "");
    expect(nestedSeriesUid).toBe(topSeriesUid);
    expect(nestedSeriesUid.startsWith("2.25.")).toBe(true);

    const postScan = scanDicom(cleaned.bytes, { file: "nested-sq.safe.dcm" });
    expect(postScan.findings).toHaveLength(0);
    expect(postScan.score).toBe(100);
    expect(postScan.grade).toBe("A+");
  });

  it("scrubs PHI inside DICOM Structured Reports (0040,A730) & narrative TextValue while preserving radiology metrics", () => {
    const srBytes = buildSampleDicomBytes("sr-report");
    const initialScan = scanDicom(srBytes, { file: "sr-chest.dcm" });
    expect(initialScan.modality).toBe("SR");
    expect(initialScan.findings.some((f) => f.tag === "0040,A075")).toBe(true);
    expect(initialScan.findings.some((f) => f.tag === "0040,A123")).toBe(true);
    expect(initialScan.findings.some((f) => f.tag === "0040,A160")).toBe(true);
    expect(initialScan.findings.some((f) => f.tag === "0010,4000")).toBe(true);

    const cleaned = deidentifyDicom(srBytes, { profile: "basic", secret: "sr-secret" });
    expect(cleaned.pixelDataIntact).toBe(true);

    const reparsed = parseDicomPart10(cleaned.bytes);
    const contentSeq = reparsed.elements.find((el) => el.tag === "0040,A730");
    expect(contentSeq).toBeDefined();
    const items = parseSequenceItems(contentSeq?.rawValue ?? new Uint8Array(), false, true);
    expect(items).toHaveLength(1);
    const textValEl = items?.[0]?.find((el) => el.tag === "0040,A160");
    const scrubbedText = Buffer.from(textValEl?.rawValue ?? [])
      .toString("utf-8")
      .trim();
    expect(scrubbedText).toContain("14.2 mm RUL nodule (SUVmax 6.4)");
    expect(scrubbedText).not.toContain("Carter, Elena");
    expect(scrubbedText).not.toContain("MRN-SR-9910");
    expect(scrubbedText).not.toContain("dr.vance@clinic.org");
    expect(scrubbedText).not.toContain("415-555-0192");

    const commentsEl = reparsed.elements.find((el) => el.tag === "0010,4000");
    const commentsText = Buffer.from(commentsEl?.rawValue ?? [])
      .toString("utf-8")
      .trim();
    expect(commentsText).toContain("HU +42 L4-L5");
    expect(commentsText).not.toContain("Elena Carter");

    const postScan = scanDicom(cleaned.bytes, { file: "sr-chest.safe.dcm" });
    expect(postScan.findings).toHaveLength(0);
    expect(postScan.score).toBe(100);
    expect(postScan.grade).toBe("A+");

    const shifted = deidentifyDicom(srBytes, {
      profile: "retain-dates-shifted",
      secret: "sr-shift-secret",
    });
    const shiftedSeq = shifted.bytes;
    const postShifted = scanDicom(shiftedSeq, {
      file: "sr-chest.shifted.dcm",
      profile: "retain-dates-shifted",
    });
    expect(postShifted.score).toBe(100);
  });

  it("scans, de-identifies & exports DICOMweb PS3.18 QIDO-RS JSON while preserving PixelData BulkDataURI", () => {
    const ctBytes = buildSampleDicomBytes("ct-chest");
    const webObj = toDicomWebJson(ctBytes);
    expect(isDicomWebJson(webObj)).toBe(true);
    expect(isDicomWebJson({ hello: "world" })).toBe(false);
    expect(webObj["00080060"]?.Value?.[0]).toBe("CT");

    const qidoArray = [
      {
        "00080018": { vr: "UI", Value: ["1.2.840.113619.2.55.3.1001"] },
        "00080060": { vr: "CS", Value: ["CT"] },
        "00100010": { vr: "PN", Value: [{ Alphabetic: "Vance^Eleanor" }] },
        "00100020": { vr: "LO", Value: ["MRN-WEB-01"] },
        "00100030": { vr: "DA", Value: ["19320410"] },
        "00080020": { vr: "DA", Value: ["20260301"] },
        "0020000D": { vr: "UI", Value: ["1.2.840.113619.2.55.3.999"] },
        "00090010": { vr: "LO", Value: ["VENDOR_PRIVATE_WEB"] },
        "0040A160": {
          vr: "UT",
          Value: ["Patient Eleanor Vance (MRN-WEB-01), email dr.vance@clinic.org, nodule 14.2 mm."],
        },
        "0040A730": {
          vr: "SQ",
          Value: [
            {
              "0040A075": { vr: "PN", Value: [{ Alphabetic: "House^Gregory" }] },
              "0040A124": { vr: "UI", Value: ["1.2.840.113619.2.55.3.1001"] },
            },
          ],
        },
        "7FE00010": {
          vr: "OB",
          BulkDataURI: "https://pacs.example.org/wado-rs/studies/1/frames/1",
        },
      },
    ];

    const scanned = scanDicomWebJson(qidoArray);
    expect(scanned.datasetCount).toBe(1);
    expect(scanned.findings.length).toBeGreaterThanOrEqual(8);

    const res = deidentifyDicomWebJson(qidoArray, {
      profile: "retain-dates-shifted",
      secret: "dicomweb-test-key",
    });
    expect(APP_VERSION).toBe("0.34.0");
    expect(res.scoreAfter).toBe(100);
    expect(res.remappedUids).toBeGreaterThanOrEqual(3);
    const safeItem =
      (res.data as Array<Record<string, { Value?: unknown[]; BulkDataURI?: string }>>)[0] ?? {};
    expect(safeItem["00090010"]).toBeUndefined();
    expect(safeItem["00100010"]?.Value?.[0]).toEqual({ Alphabetic: "ANONYMOUS" });
    expect(safeItem["00100030"]?.Value?.[0]).toBe("19000101");
    expect(safeItem["00080020"]?.Value?.[0]).not.toBe("20260301");
    expect(safeItem["00120062"]?.Value?.[0]).toBe("YES");
    expect(safeItem["7FE00010"]?.BulkDataURI).toBe(
      "https://pacs.example.org/wado-rs/studies/1/frames/1",
    );
    expect(String(safeItem["0040A160"]?.Value?.[0])).toContain("14.2 mm");
    expect(String(safeItem["0040A160"]?.Value?.[0])).not.toContain("dr.vance@clinic.org");
    const sqItem = safeItem["0040A730"]?.Value?.[0] as Record<string, { Value?: unknown[] }>;
    expect(sqItem["00080018"]).toBeUndefined();
    expect(sqItem["0040A075"]?.Value?.[0]).toEqual({ Alphabetic: "ANONYMOUS" });
    expect(sqItem["0040A124"]?.Value?.[0]).toBe(safeItem["00080018"]?.Value?.[0]);
    expect(verifyUidVault(res.vault, "dicomweb-test-key")).toBe(true);

    // MCP dicomguard_dicomweb tool call
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: {
        name: "dicomguard_dicomweb",
        arguments: { json: JSON.stringify(qidoArray), profile: "basic", secret: "mcp-web" },
      },
    });
    const mcpPayload = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; datasetCount: number };
    expect(mcpPayload.scoreAfter).toBe(100);
    expect(mcpPayload.datasetCount).toBe(1);

    // CLI dicomweb subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dicomguard-web-"));
    try {
      const inJson = path.join(tmpDir, "qido.json");
      const outJson = path.join(tmpDir, "qido.safe.json");
      fs.writeFileSync(inJson, JSON.stringify(qidoArray), "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "dicomweb", inJson, "--profile", "basic", "--secret", "cli-key", "-o", outJson],
        { encoding: "utf-8" },
      );
      const outParsed = JSON.parse(fs.readFileSync(outJson, "utf-8")) as Array<
        Record<string, { Value?: unknown[]; BulkDataURI?: string }>
      >;
      expect(outParsed[0]?.["00120062"]?.Value?.[0]).toBe("YES");
      expect(outParsed[0]?.["7FE00010"]?.BulkDataURI).toBe(
        "https://pacs.example.org/wado-rs/studies/1/frames/1",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("inspects, scans, and de-identifies NIfTI-1 (.nii) neuroimaging volumes keeping voxels & geometry byte-exact", () => {
    const nii = buildSampleNifti1Bytes();
    expect(isNifti1Bytes(nii)).toBe(true);

    const inspected = inspectNifti1(nii);
    expect(inspected.magic).toBe("n+1");
    expect(inspected.littleEndian).toBe(true);
    expect(inspected.dim.slice(0, 4)).toEqual([3, 4, 4, 2]);
    expect(inspected.voxOffset).toBe(384);
    expect(inspected.voxelBytes).toBe(64);
    expect(inspected.hasExtensions).toBe(true);
    expect(inspected.extensions).toHaveLength(1);
    expect(inspected.dbName).toContain("VANCE");

    const scanned = scanNifti1(nii);
    expect(scanned.compliant).toBe(false);
    expect(scanned.findings.length).toBeGreaterThanOrEqual(5);

    const cleaned = deidentifyNifti1(nii);
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.gradeAfter).toBe("A+");
    expect(cleaned.voxelPayloadPreserved).toBe(true);
    expect(cleaned.voxelSha256After).toBe(inspected.voxelSha256);
    expect(cleaned.clearedExtensions).toBe(1);

    const postInspect = inspectNifti1(cleaned.outputBytes);
    expect(postInspect.dim).toEqual(inspected.dim);
    expect(postInspect.pixdim).toEqual(inspected.pixdim);
    expect(postInspect.voxOffset).toBe(384);
    expect(postInspect.dbName).toBe("");
    expect(postInspect.auxFile).toBe("");
    expect(postInspect.intentName).toBe("");
    expect(postInspect.descrip).toBe("dicomguard-clean");
    expect(postInspect.hasExtensions).toBe(false);
    expect(scanNifti1(cleaned.outputBytes).compliant).toBe(true);

    // MCP dicomguard_nifti tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: {
        name: "dicomguard_nifti",
        arguments: { base64: bytesToBase64(nii) },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; voxelPayloadPreserved: boolean; cleanBase64: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelPayloadPreserved).toBe(true);
    expect(mcpJson.cleanBase64.length).toBeGreaterThan(100);

    // CLI sample --preset nifti-brain + nifti subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-nifti-");
    const inNii = path.join(tmpDir, "brain.nii");
    const outNii = path.join(tmpDir, "brain.safe.nii");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "nifti-brain", "-o", inNii]);
    execFileSync(process.execPath, [cliPath, "nifti", inNii, "-o", outNii]);
    const cleanBytes = new Uint8Array(fs.readFileSync(outNii));
    expect(scanNifti1(cleanBytes).score).toBe(100);
    expect(inspectNifti1(cleanBytes).voxelSha256).toBe(inspected.voxelSha256);
  });

  it("inspects, scans, and de-identifies NRRD (.nrrd) 3D Slicer volumes preserving geometry, UID vault & binary voxels", () => {
    const nrrd = buildSampleNrrdBytes();
    expect(isNrrdBytes(nrrd)).toBe(true);

    const inspected = inspectNrrd(nrrd);
    expect(inspected.magic).toBe("NRRD0004");
    expect(inspected.dimension).toBe(3);
    expect(inspected.sizes).toEqual([4, 4, 2]);
    expect(inspected.voxelByteLength).toBe(64);
    expect(inspected.comments).toHaveLength(1);
    expect(inspected.keyValues["DICOM.PatientName"]).toBe("Vance^Eleanor");
    expect(inspected.keyValues.Segment0_Name).toBe("TumorCore");

    const scanned = scanNrrd(nrrd, "basic");
    expect(scanned.compliant).toBe(false);
    expect(scanned.findings.length).toBeGreaterThanOrEqual(8);

    const shifted = deidentifyNrrd(nrrd, {
      profile: "retain-dates-shifted",
      secret: "nrrd-secret-key",
    });
    expect(shifted.scoreAfter).toBe(100);
    expect(shifted.gradeAfter).toBe("A+");
    expect(shifted.remappedUids).toBe(2);
    expect(shifted.clearedComments).toBe(1);
    expect(shifted.voxelPayloadPreserved).toBe(true);
    expect(shifted.voxelSha256After).toBe(inspected.voxelSha256);
    expect(verifyUidVault(shifted.vault, "nrrd-secret-key")).toBe(true);

    const postInspect = inspectNrrd(shifted.outputBytes);
    expect(postInspect.dimension).toBe(3);
    expect(postInspect.sizes).toEqual([4, 4, 2]);
    expect(postInspect.spaceDirections).toBe(inspected.spaceDirections);
    expect(postInspect.spaceOrigin).toBe(inspected.spaceOrigin);
    expect(postInspect.comments).toHaveLength(0);
    expect(postInspect.keyValues.Segment0_Name).toBe("TumorCore");
    expect(postInspect.keyValues.modality).toBe("MR");
    expect(postInspect.keyValues["DICOM.PatientName"]).toBe("ANONYMOUS");
    expect(postInspect.keyValues["DICOM.PatientBirthDate"]).toBe("19000101");
    expect(postInspect.keyValues["DICOM.StudyDate"]).not.toBe("20260514");
    expect(postInspect.keyValues["DICOM.StudyInstanceUID"]).toMatch(/^2\.25\.\d+$/);

    // MCP dicomguard_nrrd tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 100,
      method: "tools/call",
      params: {
        name: "dicomguard_nrrd",
        arguments: { base64: bytesToBase64(nrrd), profile: "basic", secret: "mcp-nrrd" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; voxelPayloadPreserved: boolean; remappedUids: number };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelPayloadPreserved).toBe(true);
    expect(mcpJson.remappedUids).toBe(2);

    // CLI sample --preset nrrd-slicer + nrrd subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-nrrd-");
    const inNrrd = path.join(tmpDir, "volume.nrrd");
    const outNrrd = path.join(tmpDir, "volume.safe.nrrd");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "nrrd-slicer", "-o", inNrrd]);
    execFileSync(process.execPath, [
      cliPath,
      "nrrd",
      inNrrd,
      "--profile",
      "basic",
      "--secret",
      "cli-nrrd",
      "-o",
      outNrrd,
    ]);
    const cleanBytes = new Uint8Array(fs.readFileSync(outNrrd));
    expect(scanNrrd(cleanBytes, "basic").score).toBe(100);
    expect(inspectNrrd(cleanBytes).voxelSha256).toBe(inspected.voxelSha256);
  });

  it("inspects, scans, and de-identifies ITK MetaImage (.mha/.mhd) volumes preserving TransformMatrix, Offset & binary voxels", () => {
    const mha = buildSampleMetaImageBytes();
    expect(isMetaImageBytes(mha)).toBe(true);

    const inspected = inspectMetaImage(mha);
    expect(inspected.objectType).toBe("Image");
    expect(inspected.nDims).toBe(3);
    expect(inspected.dimSize).toEqual([4, 4, 2]);
    expect(inspected.elementSpacing).toBe("0.75 0.75 1.5");
    expect(inspected.offset).toBe("-80.5 -95.0 -40.0");
    expect(inspected.voxelByteLength).toBe(64);
    expect(inspected.comments).toHaveLength(1);
    expect(inspected.keyValues.PatientName).toBe("Vance^Eleanor");

    const scanned = scanMetaImage(mha, "basic");
    expect(scanned.compliant).toBe(false);
    expect(scanned.findings.length).toBeGreaterThanOrEqual(9);

    const shifted = deidentifyMetaImage(mha, {
      profile: "retain-dates-shifted",
      secret: "mha-secret-key",
    });
    expect(shifted.scoreAfter).toBe(100);
    expect(shifted.gradeAfter).toBe("A+");
    expect(shifted.remappedUids).toBe(2);
    expect(shifted.clearedComments).toBe(1);
    expect(shifted.voxelPayloadPreserved).toBe(true);
    expect(shifted.voxelSha256After).toBe(inspected.voxelSha256);
    expect(verifyUidVault(shifted.vault, "mha-secret-key")).toBe(true);

    const postInspect = inspectMetaImage(shifted.outputBytes);
    expect(postInspect.dimSize).toEqual([4, 4, 2]);
    expect(postInspect.transformMatrix).toBe(inspected.transformMatrix);
    expect(postInspect.offset).toBe(inspected.offset);
    expect(postInspect.elementSpacing).toBe(inspected.elementSpacing);
    expect(postInspect.comments).toHaveLength(0);
    expect(postInspect.keyValues.Modality).toBe("CT");
    expect(postInspect.keyValues.PatientIdentityRemoved).toBe("YES");
    expect(postInspect.keyValues.PatientName).toBe("ANONYMOUS");
    expect(postInspect.keyValues.PatientBirthDate).toBe("19000101");
    expect(postInspect.keyValues.StudyDate).not.toBe("20260514");
    expect(postInspect.keyValues.StudyInstanceUID).toMatch(/^2\.25\.\d+$/);

    // MCP tools list (34 total including dicomguard_tck)
    const listRes = handleMcpRequest({ jsonrpc: "2.0", id: 101, method: "tools/list" });
    const tools = (listRes?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools).toHaveLength(34);
    expect(tools.some((t) => t.name === "dicomguard_mhd")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_bids")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_mgh")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_gifti")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_edf")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_svs")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_dicomdir")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_afni")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_interfile")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_parrec")).toBe(true);
    expect(tools.some((t) => t.name === "dicomguard_mrtrix")).toBe(true);

    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 102,
      method: "tools/call",
      params: {
        name: "dicomguard_mhd",
        arguments: { base64: bytesToBase64(mha), profile: "basic", secret: "mcp-mha" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; voxelPayloadPreserved: boolean; remappedUids: number };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelPayloadPreserved).toBe(true);
    expect(mcpJson.remappedUids).toBe(2);

    // CLI sample --preset mha-elastix + mhd subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-mhd-");
    const inMha = path.join(tmpDir, "volume.mha");
    const outMha = path.join(tmpDir, "volume.safe.mha");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "mha-elastix", "-o", inMha]);
    execFileSync(process.execPath, [
      cliPath,
      "mhd",
      inMha,
      "--profile",
      "basic",
      "--secret",
      "cli-mha",
      "-o",
      outMha,
    ]);
    const cleanBytes = new Uint8Array(fs.readFileSync(outMha));
    expect(scanMetaImage(cleanBytes, "basic").score).toBe(100);
    expect(inspectMetaImage(cleanBytes).voxelSha256).toBe(inspected.voxelSha256);
  });

  it("inspects, scans, and de-identifies BIDS neuroimaging JSON sidecars preserving physics & MCP/CLI wiring", () => {
    const sample = buildSampleBidsSidecarJson();
    expect(isBidsSidecarJson(sample)).toBe(true);
    expect(isBidsSidecarJson('{"00100010":{"vr":"PN","Value":[{"Alphabetic":"A"}]}}')).toBe(false);

    const before = scanBidsSidecar(sample, "basic");
    expect(before.compliant).toBe(false);
    expect(before.findings.length).toBeGreaterThanOrEqual(10);

    const shifted = deidentifyBidsSidecar(sample, {
      profile: "retain-dates-shifted",
      secret: "bids-secret-key",
    });
    expect(shifted.scoreAfter).toBe(100);
    expect(shifted.remappedUids).toBe(2);
    expect(verifyUidVault(shifted.vault, "bids-secret-key")).toBe(true);

    const post = inspectBidsSidecar(shifted.output);
    expect(post.modality).toBe("MR");
    expect(post.repetitionTime).toBe(2.3);
    expect(post.echoTime).toBe(0.00298);
    expect(post.fieldStrength).toBe(3);
    expect(post.patientIdentityRemoved).toBe(true);
    expect(post.data.FlipAngle).toBe(9);
    expect(post.data.SliceTiming).toEqual([0, 0.45, 0.1, 0.55]);
    expect(post.data.PatientName).toBe("ANONYMOUS");
    expect(post.data.PatientID).toBe("ANON");
    expect(post.data.PatientBirthDate).toBe("1900-01-01");
    expect(post.data.InstitutionName).toBeUndefined();
    expect(post.data.StudyDate).not.toBe("2026-05-14");
    expect(post.data.AcquisitionDateTime).not.toBe("2026-05-14T09:30:12.000000");
    expect(String(post.data.SeriesDescription)).not.toContain("123-45-6789");
    expect(String(post.data.SeriesDescription)).not.toContain("Eleanor");
    expect(String(post.data.StudyInstanceUID)).toMatch(/^2\.25\.\d+$/);
    expect(scanBidsSidecar(shifted.output, "retain-dates-shifted").score).toBe(100);

    // Basic & retain-device profiles
    const retained = deidentifyBidsSidecar(sample, {
      profile: "retain-device",
      secret: "bids-dev",
    });
    expect(retained.scoreAfter).toBe(100);
    expect(retained.data.DeviceSerialNumber).toBe("SN-44891");
    expect(retained.data.StationName).toBe("MR3T-PRISMA-1");
    expect(retained.data.StudyDate).toBeUndefined();

    // MCP dicomguard_bids tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 103,
      method: "tools/call",
      params: {
        name: "dicomguard_bids",
        arguments: { json: sample, profile: "basic", secret: "mcp-bids" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; remappedUids: number; modality: string };
    expect(mcpJson.modality).toBe("MR");
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.remappedUids).toBe(2);

    // CLI sample --preset bids-sidecar + bids subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-bids-");
    const inJson = path.join(tmpDir, "sub-01_T1w.json");
    const outJson = path.join(tmpDir, "sub-01_T1w.safe.json");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "bids-sidecar", "-o", inJson]);
    execFileSync(process.execPath, [
      cliPath,
      "bids",
      inJson,
      "--profile",
      "basic",
      "--secret",
      "cli-bids",
      "-o",
      outJson,
    ]);
    const cleanText = fs.readFileSync(outJson, "utf-8");
    expect(scanBidsSidecar(cleanText, "basic").score).toBe(100);
    expect(cleanText).toContain('"RepetitionTime": 2.3');
  });

  it("inspects, scans, and de-identifies FreeSurfer (.mgh) volumes preserving RAS cosines, scan floats & binary voxels (v0.11.0)", () => {
    const sample = buildSampleMghBytes();
    expect(isMghBytes(sample)).toBe(true);
    expect(isMghBytes(new Uint8Array([0, 1, 2, 3]))).toBe(false);

    const inspected = inspectMgh(sample);
    expect(inspected.version).toBe(1);
    expect(inspected.width).toBe(4);
    expect(inspected.height).toBe(4);
    expect(inspected.depth).toBe(2);
    expect(inspected.nframes).toBe(1);
    expect(inspected.dataTypeName).toBe("MRI_SHORT");
    expect(inspected.voxelBytes).toBe(64);
    expect(inspected.headerPaddingDirty).toBe(true);
    expect(inspected.provenanceByteLength).toBeGreaterThan(50);
    expect(inspected.scanParams?.tr).toBeCloseTo(2300.0, 2);
    expect(inspected.scanParams?.te).toBeCloseTo(2.98, 2);

    const beforeScan = scanMgh(sample);
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.score).toBeLessThan(100);
    expect(beforeScan.findings.some((f) => f.region === "header-padding")).toBe(true);
    expect(beforeScan.findings.some((f) => f.region === "provenance-footer")).toBe(true);

    const cleaned = deidentifyMgh(sample);
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.voxelPayloadPreserved).toBe(true);
    expect(cleaned.voxelSha256After).toBe(inspected.voxelSha256);
    expect(cleaned.scanParamsPreserved).toBe(true);
    expect(cleaned.clearedPaddingBytes).toBeGreaterThan(0);
    expect(cleaned.strippedProvenanceBytes).toBe(inspected.provenanceByteLength);

    const postInspect = inspectMgh(cleaned.outputBytes);
    expect(postInspect.headerPaddingDirty).toBe(false);
    expect(postInspect.provenanceByteLength).toBe(0);
    expect(postInspect.xRas).toEqual(inspected.xRas);
    expect(postInspect.cRas).toEqual(inspected.cRas);
    expect(postInspect.scanParams?.fov).toBeCloseTo(256.0, 2);
    expect(scanMgh(cleaned.outputBytes).compliant).toBe(true);

    // MCP dicomguard_mgh tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 104,
      method: "tools/call",
      params: {
        name: "dicomguard_mgh",
        arguments: { base64: bytesToBase64(sample) },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      voxelPayloadPreserved: boolean;
      scanParamsPreserved: boolean;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelPayloadPreserved).toBe(true);
    expect(mcpJson.scanParamsPreserved).toBe(true);

    // CLI sample --preset mgh-freesurfer + mgh subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-mgh-");
    const inMgh = path.join(tmpDir, "brain.mgh");
    const outMgh = path.join(tmpDir, "brain.safe.mgh");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "mgh-freesurfer", "-o", inMgh]);
    execFileSync(process.execPath, [cliPath, "mgh", inMgh, "-o", outMgh]);
    const outBytes = new Uint8Array(fs.readFileSync(outMgh));
    expect(scanMgh(outBytes).score).toBe(100);
    expect(inspectMgh(outBytes).voxelSha256).toBe(inspected.voxelSha256);
  });

  it("inspects, scans, and de-identifies GIfTI (.gii) cortical surface meshes preserving vertices, triangles & transform matrices (v0.12.0)", () => {
    const sample = buildSampleGifti();
    expect(isGiftiText(sample)).toBe(true);
    expect(isGiftiText("<html/>")).toBe(false);

    const inspected = inspectGifti(sample);
    expect(inspected.version).toBe("1.0");
    expect(inspected.dataArrayCount).toBe(2);
    expect(inspected.intents).toEqual(["NIFTI_INTENT_POINTSET", "NIFTI_INTENT_TRIANGLE"]);
    expect(inspected.anatomicalStructurePrimary).toBe("CortexLeft");
    expect(inspected.geometricType).toBe("Pial");
    expect(inspected.topologicalType).toBe("Closed");

    const beforeScan = scanGifti(sample);
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.score).toBeLessThan(100);
    expect(beforeScan.findings.some((f) => f.region === "xml-comment")).toBe(true);
    expect(beforeScan.findings.some((f) => f.key === "SubjectID")).toBe(true);

    const cleaned = deidentifyGifti(sample, {
      profile: "basic",
      secret: "gifti-test-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.meshPayloadPreserved).toBe(true);
    expect(cleaned.meshSha256After).toBe(inspected.meshSha256);
    expect(cleaned.strippedComments).toBeGreaterThanOrEqual(1);
    expect(cleaned.remappedUids).toBeGreaterThanOrEqual(1);
    expect(cleaned.outputText).not.toContain("Nguyen^Alice");
    expect(cleaned.outputText).not.toContain("SUBJ-09412");
    expect(cleaned.outputText).not.toContain("/Users/jdoe");
    expect(cleaned.outputText).toContain("CortexLeft");
    expect(cleaned.outputText).toContain("Pial");
    expect(cleaned.outputText).toContain("Closed");
    expect(cleaned.outputText).toContain("NIFTI_XFORM_TALAIRACH");

    const shifted = deidentifyGifti(sample, {
      profile: "retain-dates-shifted",
      secret: "gifti-test-key",
    });
    expect(shifted.scoreAfter).toBe(100);
    expect(shifted.meshPayloadPreserved).toBe(true);
    expect(shifted.outputText).not.toContain("20260415");

    // MCP dicomguard_gifti tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 105,
      method: "tools/call",
      params: {
        name: "dicomguard_gifti",
        arguments: { xml: sample, profile: "basic", secret: "gifti-mcp-key" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      meshPayloadPreserved: boolean;
      remappedUids: number;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.meshPayloadPreserved).toBe(true);
    expect(mcpJson.remappedUids).toBeGreaterThanOrEqual(1);

    // CLI sample --preset gifti-surface + gifti subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-gifti-");
    const inGii = path.join(tmpDir, "lh.pial.gii");
    const outGii = path.join(tmpDir, "lh.pial.safe.gii");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "gifti-surface", "-o", inGii]);
    execFileSync(process.execPath, [cliPath, "gifti", inGii, "-o", outGii]);
    const outText = fs.readFileSync(outGii, "utf-8");
    expect(scanGifti(outText).score).toBe(100);
    expect(inspectGifti(outText).meshSha256).toBe(inspected.meshSha256);
  });

  it("inspects, scans, and de-identifies EDF/EDF+ (.edf) EEG/PSG binaries preserving signal headers & waveforms bit-for-bit (v0.13.0)", () => {
    const sample = buildSampleEdfBytes();
    expect(isEdfBytes(sample)).toBe(true);
    expect(isEdfBytes(new Uint8Array([1, 2, 3]))).toBe(false);

    const inspected = inspectEdf(sample);
    expect(inspected.format).toBe("EDF+");
    expect(inspected.numSignals).toBe(2);
    expect(inspected.headerBytes).toBe(768);
    expect(inspected.signalLabels).toEqual(["EEG Fp1-Ref", "ECG II"]);
    expect(inspected.patientId).toContain("Nguyen_Thi_Lan");
    expect(inspected.recordingId).toContain("Dr_Tran");

    const scanned = scanEdf(sample, "basic");
    expect(scanned.compliant).toBe(false);
    expect(scanned.score).toBeLessThan(100);
    expect(scanned.findings.length).toBeGreaterThanOrEqual(4);

    // Basic profile clears patient, recording, startDate, startTime & preserves bytes[256..] bit-for-bit
    const basicRes = deidentifyEdf(sample, { profile: "basic", secret: "edf-key" });
    expect(basicRes.scoreAfter).toBe(100);
    expect(basicRes.gradeAfter).toBe("A+");
    expect(basicRes.signalPayloadPreserved).toBe(true);
    expect(basicRes.signalSha256After).toBe(inspected.signalSha256);
    const basicHdr = inspectEdf(basicRes.outputBytes);
    expect(basicHdr.patientId).toBe("X X X X");
    expect(basicHdr.recordingId).toBe("Startdate X X X X");
    expect(basicHdr.startDate).toBe("01.01.85");
    expect(basicHdr.startTime).toBe("00.00.00");

    // Date-shifted profile shifts startDate consistently while anonymizing patient/staff
    const shiftedRes = deidentifyEdf(sample, {
      profile: "retain-dates-shifted",
      secret: "edf-key",
    });
    expect(shiftedRes.scoreAfter).toBe(100);
    expect(shiftedRes.signalPayloadPreserved).toBe(true);
    const shiftedHdr = inspectEdf(shiftedRes.outputBytes);
    expect(shiftedHdr.startDate).not.toBe("18.11.25");
    expect(shiftedHdr.recordingId).not.toContain("Dr_Tran");
    expect(shiftedHdr.recordingId).not.toContain("18-NOV-2025");

    // Retain-device profile keeps NihonKohden_EEG1200 equipment code
    const devRes = deidentifyEdf(sample, { profile: "retain-device" });
    expect(devRes.scoreAfter).toBe(100);
    expect(inspectEdf(devRes.outputBytes).recordingId).toBe("Startdate X X X NihonKohden_EEG1200");

    // Verify padded Base64 round-trip preserves non-3-multiple binary lengths (e.g. 784 bytes)
    expect(base64ToBytes(bytesToBase64(new Uint8Array([1, 2, 3, 4])))).toEqual(
      new Uint8Array([1, 2, 3, 4]),
    );
    expect(base64ToBytes(bytesToBase64(new Uint8Array([10, 20, 30, 40, 50])))).toEqual(
      new Uint8Array([10, 20, 30, 40, 50]),
    );

    // MCP dicomguard_edf tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 106,
      method: "tools/call",
      params: {
        name: "dicomguard_edf",
        arguments: { base64: bytesToBase64(sample), profile: "basic", secret: "mcp-edf" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; signalPayloadPreserved: boolean; signalSha256After: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.signalPayloadPreserved).toBe(true);
    expect(mcpJson.signalSha256After).toBe(inspected.signalSha256);

    // CLI sample --preset edf-eeg + edf subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-edf-");
    const inEdf = path.join(tmpDir, "sleep.edf");
    const outEdf = path.join(tmpDir, "sleep.safe.edf");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "edf-eeg", "-o", inEdf]);
    execFileSync(process.execPath, [cliPath, "edf", inEdf, "-o", outEdf]);
    const outBuf = fs.readFileSync(outEdf);
    expect(scanEdf(outBuf, "basic").score).toBe(100);
    expect(inspectEdf(outBuf).signalSha256).toBe(inspected.signalSha256);
  });

  it("inspects, scans, and de-identifies Digital Pathology Aperio SVS / TIFF binaries preserving pixels bit-for-bit (v0.14.0)", () => {
    const sample = buildSampleSvsBytes();
    expect(isSvsTiffBytes(sample)).toBe(true);
    expect(isSvsTiffBytes(new Uint8Array([1, 2, 3, 4]))).toBe(false);

    const inspected = inspectSvsTiff(sample);
    expect(inspected.variant).toBe("Aperio SVS");
    expect(inspected.endianness).toBe("LE");
    expect(inspected.width).toBe(40960);
    expect(inspected.height).toBe(30720);
    expect(inspected.artist).toContain("Tran Hoang Tu");
    expect(inspected.hasExifIfd).toBe(true);
    expect(inspected.hasGpsIfd).toBe(true);
    expect(inspected.hasAssociatedLabelOrMacro).toBe(true);

    const scanned = scanSvsTiff(sample, "basic");
    expect(scanned.compliant).toBe(false);
    expect(scanned.score).toBeLessThan(100);
    expect(scanned.findings.length).toBeGreaterThanOrEqual(8);

    // Basic profile clears ASCII PHI, Aperio slide/user tags, EXIF/GPS pointers & preserves pixel SHA-256
    const basicRes = deidentifySvsTiff(sample, { profile: "basic", secret: "svs-key" });
    expect(basicRes.scoreAfter).toBe(100);
    expect(basicRes.gradeAfter).toBe("A+");
    expect(basicRes.pixelPayloadPreserved).toBe(true);
    expect(basicRes.pixelSha256After).toBe(inspected.pixelSha256);
    const basicHdr = inspectSvsTiff(basicRes.outputBytes);
    expect(basicHdr.artist).toBe("ANONYMOUS");
    expect(basicHdr.documentName).toBe("ANONYMOUS");
    expect(basicHdr.hostComputer).toBe("ANONYMOUS");
    expect(basicHdr.dateTime).toBe("1900:01:01 00:00:00");
    expect(basicHdr.hasExifIfd).toBe(false);
    expect(basicHdr.hasGpsIfd).toBe(false);
    expect(basicHdr.imageDescription).toContain("AppMag = 40");
    expect(basicHdr.imageDescription).not.toContain("PathLab_Dr_Tran");

    // Date-shifted profile shifts DateTime and Aperio Date consistently while anonymizing staff
    const shiftedRes = deidentifySvsTiff(sample, {
      profile: "retain-dates-shifted",
      secret: "svs-key",
    });
    expect(shiftedRes.scoreAfter).toBe(100);
    expect(shiftedRes.pixelPayloadPreserved).toBe(true);
    const shiftedHdr = inspectSvsTiff(shiftedRes.outputBytes);
    expect(shiftedHdr.dateTime).not.toBe("2026:04:10 14:22:10");
    expect(shiftedHdr.artist).toBe("ANONYMOUS");

    // Retain-device profile keeps Leica/Aperio scanner metadata
    const devRes = deidentifySvsTiff(sample, { profile: "retain-device" });
    expect(devRes.scoreAfter).toBe(100);
    expect(inspectSvsTiff(devRes.outputBytes).make).toBe("Leica Biosystems");

    // MCP dicomguard_svs tool
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 107,
      method: "tools/call",
      params: {
        name: "dicomguard_svs",
        arguments: { base64: bytesToBase64(sample), profile: "basic", secret: "mcp-svs" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; pixelPayloadPreserved: boolean; pixelSha256After: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.pixelPayloadPreserved).toBe(true);
    expect(mcpJson.pixelSha256After).toBe(inspected.pixelSha256);

    // CLI sample --preset svs-pathology + svs subcommand E2E
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-svs-");
    const inSvs = path.join(tmpDir, "biopsy.svs");
    const outSvs = path.join(tmpDir, "biopsy.safe.svs");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "svs-pathology", "-o", inSvs]);
    execFileSync(process.execPath, [cliPath, "svs", inSvs, "-o", outSvs]);
    const outSvsBuf = fs.readFileSync(outSvs);
    expect(scanSvsTiff(outSvsBuf, "basic").score).toBe(100);
    expect(inspectSvsTiff(outSvsBuf).pixelSha256).toBe(inspected.pixelSha256);
  });

  it("inspects, scans, and de-identifies DICOMDIR Media Storage Directory preserving hierarchy & ReferencedFileID paths (v0.15.0)", () => {
    const sample = buildSampleDicomDirBytes();
    expect(isDicomDirBytes(sample)).toBe(true);

    const inspected = inspectDicomDir(sample);
    expect(inspected.isDicomDir).toBe(true);
    expect(inspected.mediaStorageSopClassUid).toBe("1.2.840.10008.1.3.10");
    expect(inspected.recordCount).toBe(4);
    expect(inspected.patientCount).toBe(1);
    expect(inspected.studyCount).toBe(1);
    expect(inspected.seriesCount).toBe(1);
    expect(inspected.imageCount).toBe(1);
    expect(inspected.referencedFileIds).toEqual(["IMG00001\\SLICE001"]);
    expect(inspected.patientNames[0]).toContain("Tran^Minh");

    const scanned = scanDicomDir(sample, { profile: "basic" });
    expect(scanned.findings.length).toBeGreaterThanOrEqual(8);
    expect(scanned.score).toBeLessThan(100);

    const basicRes = deidentifyDicomDir(sample, { profile: "basic", secret: "dicomdir-key" });
    expect(basicRes.scoreAfter).toBe(100);
    expect(basicRes.gradeAfter).toBe("A+");
    expect(basicRes.directoryStructurePreserved).toBe(true);
    expect(basicRes.referencedFileIdsPreserved).toBe(true);
    expect(basicRes.headerAfter.patientNames).toEqual(["ANONYMOUS"]);
    expect(basicRes.headerAfter.referencedFileIds).toEqual(["IMG00001\\SLICE001"]);

    const shiftedRes = deidentifyDicomDir(sample, {
      profile: "retain-dates-shifted",
      secret: "dicomdir-key",
    });
    expect(shiftedRes.scoreAfter).toBe(100);
    expect(shiftedRes.headerAfter.studyDates[0]).not.toBe("20260410");
    expect(shiftedRes.directoryStructurePreserved).toBe(true);

    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 108,
      method: "tools/call",
      params: {
        name: "dicomguard_dicomdir",
        arguments: { base64: bytesToBase64(sample), profile: "basic", secret: "mcp-ddir" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      directoryStructurePreserved: boolean;
      referencedFileIdsPreserved: boolean;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.directoryStructurePreserved).toBe(true);
    expect(mcpJson.referencedFileIdsPreserved).toBe(true);

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-ddir-");
    const inDirFile = path.join(tmpDir, "DICOMDIR");
    const outDirFile = path.join(tmpDir, "DICOMDIR.safe");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "dicomdir", "-o", inDirFile]);
    execFileSync(process.execPath, [cliPath, "dicomdir", inDirFile, "-o", outDirFile]);
    const outBuf = fs.readFileSync(outDirFile);
    expect(scanDicomDir(outBuf, { profile: "basic" }).score).toBe(100);
    expect(inspectDicomDir(outBuf).referencedFileIds).toEqual(["IMG00001\\SLICE001"]);
  });

  it("inspects, scans, and de-identifies BrainVision .vhdr/.vmrk BIDS-EEG headers & markers (v0.16.0)", () => {
    const sampleVhdr = buildSampleBrainVisionText("vhdr");
    const sampleVmrk = buildSampleBrainVisionText("vmrk");
    expect(isBrainVisionText(sampleVhdr)).toBe(true);
    expect(isBrainVisionText(sampleVmrk)).toBe(true);

    const inspectedVhdr = inspectBrainVision(sampleVhdr);
    expect(inspectedVhdr.format).toBe("vhdr");
    expect(inspectedVhdr.numberOfChannels).toBe(4);
    expect(inspectedVhdr.channelCount).toBe(4);
    expect(inspectedVhdr.samplingInterval).toBe(2000);

    const vhdrScan = scanBrainVision(sampleVhdr, "basic");
    expect(vhdrScan.findings.length).toBeGreaterThanOrEqual(7);
    expect(vhdrScan.score).toBeLessThan(100);

    const vhdrClean = deidentifyBrainVision(sampleVhdr, {
      profile: "basic",
      secret: "bv-test-key",
    });
    expect(vhdrClean.scoreAfter).toBe(100);
    expect(vhdrClean.gradeAfter).toBe("A+");
    expect(vhdrClean.channelCountPreserved).toBe(true);
    expect(vhdrClean.outputText).not.toContain("John Doe");
    expect(vhdrClean.outputText).not.toContain("MRN-884120");
    expect(vhdrClean.outputText).not.toContain("1978-11-04");
    expect(vhdrClean.outputText).not.toContain("neuro-lab@mercy-hospital.org");
    expect(vhdrClean.outputText).toContain("DataFile=sub-anon_eeg.eeg");
    expect(vhdrClean.outputText).toContain("Ch1=Fp1,,0.1,µV");

    const vmrkBasic = deidentifyBrainVision(sampleVmrk, {
      profile: "basic",
      secret: "bv-test-key",
    });
    expect(vmrkBasic.scoreAfter).toBe(100);
    expect(vmrkBasic.markerPositionsPreserved).toBe(true);
    expect(vmrkBasic.outputText).toContain("Mk1=New Segment,,1,1,0,19000101000000000000");
    expect(vmrkBasic.outputText).toContain("Mk2=Stimulus,S  1,250,1,0");

    const vmrkShifted = deidentifyBrainVision(sampleVmrk, {
      profile: "retain-dates-shifted",
      secret: "bv-test-key",
    });
    expect(vmrkShifted.scoreAfter).toBe(100);
    expect(vmrkShifted.markerPositionsPreserved).toBe(true);
    expect(vmrkShifted.headerAfter.segmentTimestamps[0]).not.toBe("20260418093015125000");
    expect(vmrkShifted.headerAfter.segmentTimestamps[0]).toMatch(/^\d{8}0{12}$/);

    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 109,
      method: "tools/call",
      params: {
        name: "dicomguard_brainvision",
        arguments: { text: sampleVhdr, profile: "basic", secret: "mcp-bv" },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; channelCountPreserved: boolean };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.channelCountPreserved).toBe(true);

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-bv-");
    const inBv = path.join(tmpDir, "eeg.vhdr");
    const outBv = path.join(tmpDir, "eeg.safe.vhdr");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "brainvision", "-o", inBv]);
    execFileSync(process.execPath, [cliPath, "brainvision", inBv, "-o", outBv]);
    const outText = fs.readFileSync(outBv, "utf-8");
    expect(scanBrainVision(outText, "basic").score).toBe(100);
    expect(inspectBrainVision(outText).channelCount).toBe(4);
  });

  it("inspects, scans, and de-identifies PhysioNet WFDB .hea waveform headers (v0.17.0)", () => {
    const sampleHea = buildSampleWfdbText();
    expect(isWfdbText(sampleHea)).toBe(true);
    expect(isWfdbText("not a wfdb file")).toBe(false);

    const inspected = inspectWfdb(sampleHea);
    expect(inspected.numSignals).toBe(4);
    expect(inspected.samplingFrequencyHz).toBe(360);
    expect(inspected.signals).toEqual(["MLII", "V5", "ABP", "PLETH"]);

    const initialScan = scanWfdb(sampleHea, "basic");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(6);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyWfdb(sampleHea, {
      profile: "basic",
      secret: "wfdb-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.signalCountPreserved).toBe(true);
    expect(cleaned.samplingFrequencyPreserved).toBe(true);
    expect(cleaned.headerAfter.recordName).toBe("sub-anon_wfdb");
    expect(cleaned.headerAfter.baseDate).toBe("01/01/1900");
    expect(cleaned.outputText).not.toContain("Elena Rostova");
    expect(cleaned.outputText).not.toContain("MRN-884210");
    expect(cleaned.outputText).toContain("# Age: 90+");

    const shifted = deidentifyWfdb(sampleHea, {
      profile: "retain-dates-shifted",
      secret: "wfdb-shift-key",
    });
    expect(shifted.headerAfter.baseDate).not.toBe("12/04/2025");
    expect(shifted.headerAfter.baseDate).not.toBe("01/01/1900");

    // MCP dicomguard_wfdb check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 117,
      method: "tools/call",
      params: {
        name: "dicomguard_wfdb",
        arguments: {
          text: sampleHea,
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; signalCountPreserved: boolean };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.signalCountPreserved).toBe(true);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-wfdb-");
    const inHea = path.join(tmpDir, "ecg.hea");
    const outHea = path.join(tmpDir, "ecg.safe.hea");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "wfdb", "-o", inHea]);
    execFileSync(process.execPath, [cliPath, "wfdb", inHea, "-o", outHea]);
    const outText = fs.readFileSync(outHea, "utf-8");
    expect(scanWfdb(outText, "basic").score).toBe(100);
    expect(inspectWfdb(outText).numSignals).toBe(4);
  });

  it("inspects, scans, and de-identifies OME-XML (.ome.xml) microscopy metadata (v0.18.0)", () => {
    const sampleXml = buildSampleOmeXmlText();
    expect(isOmeXmlText(sampleXml)).toBe(true);
    expect(isOmeXmlText("<Patient/>")).toBe(false);

    const inspected = inspectOmeXml(sampleXml);
    expect(inspected.imageCount).toBe(1);
    expect(inspected.experimenterCount).toBe(1);
    expect(inspected.sizeX).toBe(1024);
    expect(inspected.sizeZ).toBe(16);
    expect(inspected.sizeC).toBe(3);

    const initialScan = scanOmeXml(sampleXml, "basic");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(7);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyOmeXml(sampleXml, {
      profile: "basic",
      secret: "omexml-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.dimensionsPreserved).toBe(true);
    expect(cleaned.outputText).not.toContain("Elena");
    expect(cleaned.outputText).not.toContain("Rostova");
    expect(cleaned.outputText).not.toContain("MRN-884210");
    expect(cleaned.outputText).toContain("1900-01-01T00:00:00Z");
    expect(cleaned.outputText).toContain('DimensionOrder="XYCZT"');
    expect(cleaned.outputText).toContain('Name="DAPI"');

    const shifted = deidentifyOmeXml(sampleXml, {
      profile: "retain-dates-shifted",
      secret: "omexml-shift-key",
    });
    expect(shifted.headerAfter.acquisitionDates[0]).not.toBe("2025-04-12T14:22:09Z");
    expect(shifted.headerAfter.acquisitionDates[0]).not.toBe("1900-01-01T00:00:00Z");

    // MCP dicomguard_omexml check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 118,
      method: "tools/call",
      params: {
        name: "dicomguard_omexml",
        arguments: {
          xml: sampleXml,
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; dimensionsPreserved: boolean };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.dimensionsPreserved).toBe(true);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-omexml-");
    const inXml = path.join(tmpDir, "slide.ome.xml");
    const outXml = path.join(tmpDir, "slide.safe.ome.xml");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "omexml", "-o", inXml]);
    execFileSync(process.execPath, [cliPath, "omexml", inXml, "-o", outXml]);
    const outText = fs.readFileSync(outXml, "utf-8");
    expect(scanOmeXml(outText, "basic").score).toBe(100);
    expect(inspectOmeXml(outText).sizeX).toBe(1024);
  });

  it("inspects, scans, and de-identifies Analyze 7.5 (.hdr) headers in LE/BE while preserving geometry & voxels (v0.19.0)", () => {
    const sampleLe = buildSampleAnalyze75Bytes(true);
    const sampleBe = buildSampleAnalyze75Bytes(false);
    expect(isAnalyze75Bytes(sampleLe)).toBe(true);
    expect(isAnalyze75Bytes(sampleBe)).toBe(true);
    expect(isAnalyze75Bytes(buildSampleNifti1Bytes())).toBe(false);

    const hdr = inspectAnalyze75(sampleLe);
    expect(hdr.littleEndian).toBe(true);
    expect(hdr.dim.slice(0, 4)).toEqual([3, 64, 64, 32]);
    expect(hdr.patientId).toBe("MRN448210");
    expect(hdr.expDate).toBe("2026-03-14");
    expect(hdr.scannum).toBe("ACC-99182");

    const hdrBe = inspectAnalyze75(sampleBe);
    expect(hdrBe.littleEndian).toBe(false);
    expect(hdrBe.dim.slice(0, 4)).toEqual([3, 64, 64, 32]);

    const initialScan = scanAnalyze75(sampleLe);
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(8);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyAnalyze75(sampleLe);
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.voxelPayloadPreserved).toBe(true);
    expect(cleaned.voxelSha256After).toBe(cleaned.voxelSha256Before);

    const cleanHdr = inspectAnalyze75(cleaned.outputBytes);
    expect(cleanHdr.dim).toEqual(hdr.dim);
    expect(cleanHdr.pixdim).toEqual(hdr.pixdim);
    expect(cleanHdr.patientId).toBe("");
    expect(cleanHdr.expDate).toBe("");
    expect(cleanHdr.dbName).toBe("");
    expect(cleanHdr.descrip).toBe("dicomguard-clean");

    // MCP dicomguard_analyze check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 119,
      method: "tools/call",
      params: {
        name: "dicomguard_analyze",
        arguments: {
          base64: bytesToBase64(sampleLe),
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; voxelPayloadPreserved: boolean; cleanBase64: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelPayloadPreserved).toBe(true);
    expect(scanAnalyze75(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-analyze-");
    const inHdr = path.join(tmpDir, "brain.hdr");
    const outHdr = path.join(tmpDir, "brain.safe.hdr");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "analyze", "-o", inHdr]);
    execFileSync(process.execPath, [cliPath, "analyze", inHdr, "-o", outHdr]);
    const outBytes = new Uint8Array(fs.readFileSync(outHdr));
    expect(scanAnalyze75(outBytes).score).toBe(100);
    expect(inspectAnalyze75(outBytes).dim.slice(0, 4)).toEqual([3, 64, 64, 32]);
  });

  it("inspects, scans, and de-identifies AFNI (.HEAD) headers while preserving spatial geometry & BRICK attributes (v0.20.0)", () => {
    const sampleText = buildSampleAfniHeadText();
    const sampleBytes = buildSampleAfniHeadBytes();
    expect(isAfniHeadText(sampleText)).toBe(true);
    expect(isAfniHeadBytes(sampleBytes)).toBe(true);
    expect(isAfniHeadBytes(buildSampleAnalyze75Bytes())).toBe(false);

    const hdr = inspectAfniHead(sampleText);
    expect(hdr.format).toBe("afni-head");
    expect(hdr.dimensions).toEqual([64, 64, 32]);
    expect(hdr.delta).toEqual([2, 2, 3]);
    expect(hdr.origin).toEqual([-95.5, -112, -54]);
    expect(hdr.hasIjkToDicomReal).toBe(true);
    expect(hdr.noteCount).toBe(1);

    const initialScan = scanAfniHead(sampleText);
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(7);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyAfniHead(sampleText, {
      profile: "retain-dates-shifted",
      secret: "afni-secret-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.geometryPreserved).toBe(true);
    expect(cleaned.remappedIdcodes).toBe(2);
    expect(cleaned.clearedNotes).toBe(2);
    expect(cleaned.outputText).not.toContain("drhouse");
    expect(cleaned.outputText).not.toContain("MRN-88412");
    expect(cleaned.outputText).not.toContain("Vance_Eleanor");
    expect(cleaned.outputText).toContain("DG_SHIFTED_");

    const cleanHdr = inspectAfniHead(cleaned.outputText);
    expect(cleanHdr.dimensions).toEqual([64, 64, 32]);
    expect(cleanHdr.delta).toEqual([2, 2, 3]);
    expect(cleanHdr.origin).toEqual([-95.5, -112, -54]);
    expect(cleanHdr.brickTypes).toEqual([1]);

    // MCP dicomguard_afni check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 120,
      method: "tools/call",
      params: {
        name: "dicomguard_afni",
        arguments: {
          text: sampleText,
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; geometryPreserved: boolean; cleanBase64: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.geometryPreserved).toBe(true);
    expect(scanAfniHead(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-afni-");
    const inHead = path.join(tmpDir, "anat+orig.HEAD");
    const outHead = path.join(tmpDir, "anat.safe+orig.HEAD");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "afni", "-o", inHead]);
    execFileSync(process.execPath, [cliPath, "afni", inHead, "-o", outHead]);
    const outText = fs.readFileSync(outHead, "utf-8");
    expect(scanAfniHead(outText).score).toBe(100);
    expect(inspectAfniHead(outText).dimensions).toEqual([64, 64, 32]);
  });

  it("inspects, scans, and de-identifies Interfile 3.3 PET/SPECT headers while preserving physics & scaling (v0.21.0)", () => {
    const sampleText = buildSampleInterfileText();
    const sampleBytes = buildSampleInterfileBytes();
    expect(isInterfileText(sampleText)).toBe(true);
    expect(isInterfileBytes(sampleBytes)).toBe(true);
    expect(isInterfileText(buildSampleAfniHeadText())).toBe(false);

    const hdr = inspectInterfile(sampleText);
    expect(hdr.format).toBe("interfile");
    expect(hdr.matrixSizes).toEqual([256, 256, 109]);
    expect(hdr.scalingFactorsMm).toEqual([3.1818, 3.1818, 2.027]);
    expect(hdr.isotopeName).toBe("F-18");
    expect(hdr.radiopharmaceutical).toBe("Fluorodeoxyglucose (FDG)");
    expect(hdr.commentCount).toBe(1);

    const initialScan = scanInterfile(sampleText, "retain-dates-shifted");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(9);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyInterfile(sampleText, {
      profile: "retain-dates-shifted",
      secret: "interfile-test-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.geometryPreserved).toBe(true);
    expect(cleaned.remappedUids).toBe(1);
    expect(cleaned.clearedComments).toBe(1);
    expect(cleaned.outputText).not.toContain("Vance^Eleanor");
    expect(cleaned.outputText).not.toContain("MRN-88412");
    expect(cleaned.outputText).not.toContain("Dr. Emily Brooks");
    expect(cleaned.outputText).not.toContain("2026:05:14");
    expect(cleaned.outputText).not.toContain("1941:08:14");
    expect(cleaned.outputText).toContain("!name of data file := anonymized.v");
    expect(cleaned.outputText).toContain("patient identity removed := YES");

    const cleanHdr = inspectInterfile(cleaned.outputText);
    expect(cleanHdr.matrixSizes).toEqual([256, 256, 109]);
    expect(cleanHdr.isotopeName).toBe("F-18");
    expect(cleanHdr.keyValues["study uid"]).toMatch(/^2\.25\.\d+$/);

    // MCP dicomguard_interfile check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 121,
      method: "tools/call",
      params: {
        name: "dicomguard_interfile",
        arguments: {
          text: sampleText,
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; geometryPreserved: boolean; cleanBase64: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.geometryPreserved).toBe(true);
    expect(scanInterfile(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-interfile-");
    const inHdr = path.join(tmpDir, "pet.hdr");
    const outHdr = path.join(tmpDir, "pet.safe.hdr");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "interfile", "-o", inHdr]);
    execFileSync(process.execPath, [cliPath, "interfile", inHdr, "-o", outHdr]);
    const outText = fs.readFileSync(outHdr, "utf-8");
    expect(scanInterfile(outText).score).toBe(100);
    expect(inspectInterfile(outText).matrixSizes).toEqual([256, 256, 109]);
  });

  it("inspects, scans, and de-identifies Philips MRI PAR/REC headers preserving physics & slice rows (v0.22.0)", () => {
    const sampleText = buildSampleParRecText();
    const sampleBytes = buildSampleParRecBytes();
    expect(isParRecText(sampleText)).toBe(true);
    expect(isParRecBytes(sampleBytes)).toBe(true);
    expect(isParRecText(buildSampleInterfileText())).toBe(false);

    const hdr = inspectParRec(sampleText);
    expect(hdr.format).toBe("parrec");
    expect(hdr.version).toBe("V4.2");
    expect(hdr.protocolName).toBe("T1W_3D_TFE_1mm");
    expect(hdr.maxSlices).toBe(170);
    expect(hdr.imageRowCount).toBe(2);
    expect(hdr.commentCount).toBe(1);

    const initialScan = scanParRec(sampleText, "retain-dates-shifted");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(8);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyParRec(sampleText, {
      profile: "retain-dates-shifted",
      secret: "parrec-test-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.geometryPreserved).toBe(true);
    expect(cleaned.clearedComments).toBe(1);
    expect(cleaned.outputText).not.toContain("Vance^Elena");
    expect(cleaned.outputText).not.toContain("PAR-MRN-193402");
    expect(cleaned.outputText).not.toContain("Dr. Marcus Bell");
    expect(cleaned.outputText).not.toContain("2025.03.14");
    expect(cleaned.outputText).not.toContain("1934.05.12");
    expect(cleaned.outputText).toContain("1900.01.01");
    expect(cleaned.outputText).toContain("T1W_3D_TFE_1mm");
    expect(cleaned.outputText).toContain("240.00  240.00  170.00");
    expect(cleaned.outputText).toContain("#  dicomguard patient identity removed : YES");

    const cleanHdr = inspectParRec(cleaned.outputText);
    expect(cleanHdr.maxSlices).toBe(170);
    expect(cleanHdr.imageRowCount).toBe(2);
    expect(cleanHdr.repetitionTimeMs).toBe("8.120");

    // MCP dicomguard_parrec check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 122,
      method: "tools/call",
      params: {
        name: "dicomguard_parrec",
        arguments: {
          text: sampleText,
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { scoreAfter: number; geometryPreserved: boolean; cleanBase64: string };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.geometryPreserved).toBe(true);
    expect(scanParRec(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-parrec-");
    const inPar = path.join(tmpDir, "mri.PAR");
    const outPar = path.join(tmpDir, "mri.safe.PAR");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "parrec", "-o", inPar]);
    execFileSync(process.execPath, [cliPath, "parrec", inPar, "-o", outPar]);
    const outText = fs.readFileSync(outPar, "utf-8");
    expect(scanParRec(outText).score).toBe(100);
    expect(inspectParRec(outText).maxSlices).toBe(170);
  });

  it("inspects, scans, and de-identifies MRtrix3 .mif diffusion files preserving file offset & binary voxels (v0.23.0)", () => {
    const sampleText = buildSampleMrtrixText();
    const sampleBytes = buildSampleMrtrixBytes();
    expect(isMrtrixText(sampleText)).toBe(true);
    expect(isMrtrixBytes(sampleBytes)).toBe(true);
    expect(isMrtrixBytes(buildSampleAnalyze75Bytes())).toBe(false);

    const hdr = inspectMrtrix(sampleBytes);
    expect(hdr.format).toBe("mrtrix");
    expect(hdr.dimensions).toEqual([2, 2, 2, 2]);
    expect(hdr.voxelSizes).toEqual([2, 2, 2, 4.5]);
    expect(hdr.dwSchemeRows).toBe(2);
    expect(hdr.voxelByteLength).toBe(16);

    const initialScan = scanMrtrix(sampleBytes, "retain-dates-shifted");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(8);
    expect(initialScan.score).toBeLessThan(100);

    const cleaned = deidentifyMrtrix(sampleBytes, {
      profile: "retain-dates-shifted",
      secret: "mrtrix-test-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.voxelsPreserved).toBe(true);
    expect(cleaned.geometryPreserved).toBe(true);
    expect(cleaned.dataOffsetValid).toBe(true);
    expect(cleaned.remappedUids).toBe(1);

    const cleanHdr = inspectMrtrix(cleaned.outputBytes);
    expect(cleanHdr.voxelSha256).toBe(hdr.voxelSha256);
    expect(cleanHdr.dimensions).toEqual([2, 2, 2, 2]);
    expect(cleanHdr.dwSchemeRows).toBe(2);
    expect(cleanHdr.keyValues.patientbirthDate ?? cleanHdr.keyValues.patientbirthdate).toBe(
      "19000101",
    );
    expect(cleanHdr.keyValues.studyinstanceuid).toMatch(/^2\.25\.\d+$/);

    // MCP dicomguard_mrtrix check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 123,
      method: "tools/call",
      params: {
        name: "dicomguard_mrtrix",
        arguments: {
          base64: bytesToBase64(sampleBytes),
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      voxelsPreserved: boolean;
      dataOffsetValid: boolean;
      cleanBase64: string;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelsPreserved).toBe(true);
    expect(mcpJson.dataOffsetValid).toBe(true);
    expect(scanMrtrix(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-mrtrix-");
    const inMif = path.join(tmpDir, "dwi.mif");
    const outMif = path.join(tmpDir, "dwi.safe.mif");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "mrtrix", "-o", inMif]);
    execFileSync(process.execPath, [cliPath, "mrtrix", inMif, "-o", outMif]);
    const outBytes = new Uint8Array(fs.readFileSync(outMif));
    expect(scanMrtrix(outBytes).score).toBe(100);
    expect(inspectMrtrix(outBytes).voxelSha256).toBe(hdr.voxelSha256);
  });

  it("inspects, scans, and de-identifies Varian .fdf MRI files preserving matrix, TE/TR & binary pixels (v0.24.0)", () => {
    const sampleText = buildSampleFdfText();
    expect(isFdfText(sampleText)).toBe(true);
    const sampleBytes = buildSampleFdfBytes();
    expect(isFdfBytes(sampleBytes)).toBe(true);

    const hdr = inspectFdf(sampleBytes);
    expect(hdr.format).toBe("fdf");
    expect(hdr.rank).toBe(2);
    expect(hdr.spatialRank).toBe("2dfov");
    expect(hdr.matrix).toEqual([2, 2]);
    expect(hdr.roi).toEqual([24, 24, 0.5]);
    expect(hdr.bits).toBe(32);
    expect(hdr.patientName).toBe("Vance, Elena");
    expect(hdr.patientId).toBe("FDF-MRN-193402");
    expect(hdr.voxelByteLength).toBe(16);

    const initialScan = scanFdf(sampleBytes, "basic");
    expect(initialScan.score).toBeLessThan(100);
    expect(initialScan.findings.some((f) => f.key === "patient_name")).toBe(true);
    expect(initialScan.findings.some((f) => f.key === "studyid")).toBe(true);
    expect(initialScan.findings.some((f) => f.key === "operator")).toBe(true);

    const cleaned = deidentifyFdf(sampleBytes, {
      profile: "basic",
      secret: "fdf-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.gradeAfter).toBe("A+");
    expect(cleaned.voxelsPreserved).toBe(true);
    expect(cleaned.geometryPreserved).toBe(true);
    expect(cleaned.remappedUids).toBeGreaterThanOrEqual(1);
    expect(cleaned.redactedKeys).toBeGreaterThanOrEqual(6);

    const cleanHdr = inspectFdf(cleaned.outputBytes);
    expect(cleanHdr.voxelSha256).toBe(hdr.voxelSha256);
    expect(cleanHdr.matrix).toEqual([2, 2]);
    expect(cleanHdr.roi).toEqual([24, 24, 0.5]);
    expect(cleanHdr.keyValues.dob).toBe("1900-01-01");
    expect(cleanHdr.keyValues.studyid).toMatch(/^STUDY-\d+$/);

    // MCP dicomguard_fdf check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 124,
      method: "tools/call",
      params: {
        name: "dicomguard_fdf",
        arguments: {
          base64: bytesToBase64(sampleBytes),
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      voxelsPreserved: boolean;
      geometryPreserved: boolean;
      cleanBase64: string;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.voxelsPreserved).toBe(true);
    expect(mcpJson.geometryPreserved).toBe(true);
    expect(scanFdf(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-fdf-");
    const inFdf = path.join(tmpDir, "mri.fdf");
    const outFdf = path.join(tmpDir, "mri.safe.fdf");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "fdf", "-o", inFdf]);
    execFileSync(process.execPath, [cliPath, "fdf", inFdf, "-o", outFdf]);
    const outBytes = new Uint8Array(fs.readFileSync(outFdf));
    expect(scanFdf(outBytes).score).toBe(100);
    expect(inspectFdf(outBytes).voxelSha256).toBe(hdr.voxelSha256);
  });

  it("inspects, scans, and de-identifies Siemens .rda MRS spectroscopy files preserving physics & binary FID (v0.25.0)", () => {
    const sampleText = buildSampleRdaText();
    expect(isRdaText(sampleText)).toBe(true);
    const sampleBytes = buildSampleRdaBytes();
    expect(isRdaBytes(sampleBytes)).toBe(true);

    const hdr = inspectRda(sampleBytes);
    expect(hdr.format).toBe("rda");
    expect(hdr.nucleus).toBe("1H");
    expect(hdr.magneticFieldStrength).toBeCloseTo(2.89362, 4);
    expect(hdr.mrFrequency).toBeCloseTo(123.258741, 4);
    expect(hdr.tr).toBe(2000);
    expect(hdr.te).toBe(30);
    expect(hdr.vectorSize).toBe(2048);
    expect(hdr.dwellTime).toBe(500);
    expect(hdr.patientName).toBe("Vance^Elena");
    expect(hdr.patientId).toBe("RDA-MRN-193402");
    expect(hdr.fidByteLength).toBe(32);

    const initialScan = scanRda(sampleBytes, "basic");
    expect(initialScan.score).toBeLessThan(100);
    expect(initialScan.findings.some((f) => f.key === "patientname")).toBe(true);
    expect(initialScan.findings.some((f) => f.key === "studyinstanceuid")).toBe(true);
    expect(initialScan.findings.some((f) => f.key === "referringphysicianname")).toBe(true);

    const cleaned = deidentifyRda(sampleBytes, {
      profile: "basic",
      secret: "rda-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.gradeAfter).toBe("A+");
    expect(cleaned.fidPreserved).toBe(true);
    expect(cleaned.physicsPreserved).toBe(true);
    expect(cleaned.remappedUids).toBe(2);
    expect(cleaned.redactedKeys).toBeGreaterThanOrEqual(8);

    const cleanHdr = inspectRda(cleaned.outputBytes);
    expect(cleanHdr.fidSha256).toBe(hdr.fidSha256);
    expect(cleanHdr.nucleus).toBe("1H");
    expect(cleanHdr.tr).toBe(2000);
    expect(cleanHdr.te).toBe(30);
    expect(cleanHdr.vectorSize).toBe(2048);
    expect(cleanHdr.patientName).toBe("ANONYMOUS");
    expect(cleanHdr.keyValues.patientbirthdate).toBe("19000101");
    expect(cleanHdr.keyValues.studyinstanceuid).toMatch(/^2\.25\.\d+$/);

    // MCP dicomguard_rda check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 125,
      method: "tools/call",
      params: {
        name: "dicomguard_rda",
        arguments: {
          base64: bytesToBase64(sampleBytes),
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      fidPreserved: boolean;
      physicsPreserved: boolean;
      cleanBase64: string;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.fidPreserved).toBe(true);
    expect(mcpJson.physicsPreserved).toBe(true);
    expect(scanRda(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-rda-");
    const inRda = path.join(tmpDir, "spec.rda");
    const outRda = path.join(tmpDir, "spec.safe.rda");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "rda", "-o", inRda]);
    execFileSync(process.execPath, [cliPath, "rda", inRda, "-o", outRda]);
    const outBytes = new Uint8Array(fs.readFileSync(outRda));
    expect(scanRda(outBytes).score).toBe(100);
    expect(inspectRda(outBytes).fidSha256).toBe(hdr.fidSha256);
  });

  it("inspects, scans, and de-identifies Bruker ParaVision MRI JCAMP-DX files preserving physics (v0.26.0)", () => {
    const sampleText = buildSampleBrukerText();
    expect(isBrukerText(sampleText)).toBe(true);
    const sampleBytes = buildSampleBrukerBytes();
    expect(isBrukerBytes(sampleBytes)).toBe(true);

    const hdr = inspectBruker(sampleBytes);
    expect(hdr.format).toBe("bruker");
    expect(hdr.echoTime).toBe(35);
    expect(hdr.repetitionTime).toBe(2500);
    expect(hdr.matrix).toEqual([128, 128]);
    expect(hdr.fov).toEqual([25.6, 25.6]);
    expect(hdr.sliceThickness).toBe(1.2);
    expect(hdr.subjectName).toBe("Vance^Elena");
    expect(hdr.subjectId).toBe("BRUKER-MRN-193402");

    const initialScan = scanBruker(sampleBytes, "basic");
    expect(initialScan.score).toBeLessThan(100);
    expect(initialScan.findings.some((f) => f.key === "SUBJECT_name_string")).toBe(true);
    expect(initialScan.findings.some((f) => f.key === "PVM_StudyUid")).toBe(true);
    expect(initialScan.findings.some((f) => f.key === "ACQ_operator")).toBe(true);

    const cleaned = deidentifyBruker(sampleBytes, {
      profile: "basic",
      secret: "bruker-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.gradeAfter).toBe("A+");
    expect(cleaned.physicsPreserved).toBe(true);
    expect(cleaned.remappedUids).toBe(1);
    expect(cleaned.redactedKeys).toBeGreaterThanOrEqual(7);

    const cleanHdr = inspectBruker(cleaned.outputBytes);
    expect(cleanHdr.echoTime).toBe(35);
    expect(cleanHdr.repetitionTime).toBe(2500);
    expect(cleanHdr.matrix).toEqual([128, 128]);
    expect(cleanHdr.fov).toEqual([25.6, 25.6]);
    expect(cleanHdr.subjectName).toBe("ANONYMOUS");
    expect(cleanHdr.keyValues.subject_dbirth).toBe("19000101");
    expect(cleanHdr.studyUid).toMatch(/^2\.25\.\d+$/);

    // MCP dicomguard_bruker check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 126,
      method: "tools/call",
      params: {
        name: "dicomguard_bruker",
        arguments: {
          base64: bytesToBase64(sampleBytes),
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      physicsPreserved: boolean;
      cleanBase64: string;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.physicsPreserved).toBe(true);
    expect(scanBruker(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-bruker-");
    const inBruker = path.join(tmpDir, "subject");
    const outBruker = path.join(tmpDir, "subject.safe");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "bruker", "-o", inBruker]);
    execFileSync(process.execPath, [cliPath, "bruker", inBruker, "-o", outBruker]);
    const outBytes = new Uint8Array(fs.readFileSync(outBruker));
    expect(scanBruker(outBytes).score).toBe(100);
    expect(inspectBruker(outBytes).matrix).toEqual([128, 128]);
  });

  it("inspects, scans, and de-identifies HL7 v3 Annotated ECG (aECG) XML preserving waveforms (v0.27.0)", () => {
    const sampleText = buildSampleAecgText();
    expect(isAecgText(sampleText)).toBe(true);
    const sampleBytes = buildSampleAecgBytes();
    expect(isAecgBytes(sampleBytes)).toBe(true);

    const hdr = inspectAecg(sampleBytes);
    expect(hdr.format).toBe("aecg");
    expect(hdr.leadCodes).toEqual(["MDC_ECG_LEAD_I"]);
    expect(hdr.sampleScale).toBe("5.0 uV");
    expect(hdr.sampleIncrement).toBe("0.002 s");
    expect(hdr.digitsCount).toBe(7);
    expect(hdr.subjectName).toBe("Elena Vance");
    expect(hdr.subjectId).toBe("TRIAL-MRN-193402");
    expect(hdr.authorName).toBe("Dr. Marcus Bell");

    const initialScan = scanAecg(sampleBytes, "basic");
    expect(initialScan.score).toBeLessThan(100);
    expect(initialScan.findings.some((f) => f.field === "subjectDemographicPerson/name")).toBe(
      true,
    );
    expect(initialScan.findings.some((f) => f.field === "trialSubject/id/@extension")).toBe(true);
    expect(initialScan.findings.some((f) => f.field === "author/assignedPerson/name")).toBe(true);

    const cleaned = deidentifyAecg(sampleBytes, {
      profile: "basic",
      secret: "aecg-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.gradeAfter).toBe("A+");
    expect(cleaned.waveformPreserved).toBe(true);
    expect(cleaned.remappedUids).toBeGreaterThanOrEqual(2);
    expect(cleaned.redactedKeys).toBeGreaterThanOrEqual(6);

    const cleanHdr = inspectAecg(cleaned.outputBytes);
    expect(cleanHdr.digitsCount).toBe(7);
    expect(cleanHdr.sampleScale).toBe("5.0 uV");
    expect(cleanHdr.sampleIncrement).toBe("0.002 s");
    expect(cleanHdr.leadCodes).toEqual(["MDC_ECG_LEAD_I"]);
    expect(cleanHdr.subjectName).toBe("ANONYMOUS");
    expect(cleanHdr.birthDate).toBe("19000101");
    expect(cleanHdr.documentIdRoot).toMatch(/^2\.25\.\d+$/);

    // MCP dicomguard_aecg check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 127,
      method: "tools/call",
      params: {
        name: "dicomguard_aecg",
        arguments: {
          base64: bytesToBase64(sampleBytes),
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      waveformPreserved: boolean;
      cleanBase64: string;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.waveformPreserved).toBe(true);
    expect(scanAecg(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-aecg-");
    const inAecg = path.join(tmpDir, "trial.aecg.xml");
    const outAecg = path.join(tmpDir, "trial.aecg.safe.xml");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "aecg", "-o", inAecg]);
    execFileSync(process.execPath, [cliPath, "aecg", inAecg, "-o", outAecg]);
    const outBytes = new Uint8Array(fs.readFileSync(outAecg));
    expect(scanAecg(outBytes).score).toBe(100);
    expect(inspectAecg(outBytes).digitsCount).toBe(7);
  });

  it("inspects, scans, and de-identifies ISHNE 1.0 binary Holter ECG preserving waveforms & CRC-16 (v0.28.0)", () => {
    const sampleBytes = buildSampleIshneBytes();
    expect(isIshneBytes(sampleBytes)).toBe(true);

    const hdr = inspectIshne(sampleBytes);
    expect(hdr.format).toBe("ishne");
    expect(hdr.headerCrcValid).toBe(true);
    expect(hdr.nbLeads).toBe(3);
    expect(hdr.samplingRateHz).toBe(200);
    expect(hdr.subjectFirstName).toBe("Elena");
    expect(hdr.subjectLastName).toBe("Vance");
    expect(hdr.subjectId).toBe("HOLTER-MRN-193402");
    expect(hdr.waveformBytes).toBe(128);

    const initialScan = scanIshne(sampleBytes, "basic");
    expect(initialScan.score).toBeLessThan(100);
    expect(initialScan.findings.some((f) => f.field === "Subject_First_Name")).toBe(true);
    expect(initialScan.findings.some((f) => f.field === "Subject_Last_Name")).toBe(true);
    expect(initialScan.findings.some((f) => f.field === "Subject_ID")).toBe(true);
    expect(initialScan.findings.some((f) => f.field === "Birth_Date")).toBe(true);

    const cleaned = deidentifyIshne(sampleBytes, {
      profile: "basic",
      secret: "ishne-unit-key",
    });
    expect(cleaned.scoreAfter).toBe(100);
    expect(cleaned.gradeAfter).toBe("A+");
    expect(cleaned.waveformPreserved).toBe(true);
    expect(cleaned.waveformSha256).toBe(hdr.waveformSha256);
    expect(cleaned.redactedFields).toBeGreaterThanOrEqual(8);

    const cleanHdr = inspectIshne(cleaned.outputBytes);
    expect(cleanHdr.headerCrcValid).toBe(true);
    expect(cleanHdr.nbLeads).toBe(3);
    expect(cleanHdr.samplingRateHz).toBe(200);
    expect(cleanHdr.subjectFirstName).toBe("ANONYMOUS");
    expect(cleanHdr.subjectLastName).toBe("[REDACTED]");
    expect(cleanHdr.subjectId).toBe("SUBJ-REDACTED");
    expect(cleanHdr.birthDate).toBe("1900-01-01");

    // MCP dicomguard_ishne check
    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 128,
      method: "tools/call",
      params: {
        name: "dicomguard_ishne",
        arguments: {
          base64: bytesToBase64(sampleBytes),
          profile: "basic",
        },
      },
    });
    const mcpJson = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      waveformPreserved: boolean;
      cleanBase64: string;
    };
    expect(mcpJson.scoreAfter).toBe(100);
    expect(mcpJson.waveformPreserved).toBe(true);
    expect(scanIshne(base64ToBytes(mcpJson.cleanBase64)).score).toBe(100);

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = makeTempDir("dicomguard-ishne-");
    const inEcg = path.join(tmpDir, "holter.ecg");
    const outEcg = path.join(tmpDir, "holter.safe.ecg");
    execFileSync(process.execPath, [cliPath, "sample", "--preset", "ishne", "-o", inEcg]);
    execFileSync(process.execPath, [cliPath, "ishne", inEcg, "-o", outEcg]);
    const outBytes = new Uint8Array(fs.readFileSync(outEcg));
    expect(scanIshne(outBytes).score).toBe(100);
    expect(inspectIshne(outBytes).headerCrcValid).toBe(true);
    expect(inspectIshne(outBytes).waveformSha256).toBe(hdr.waveformSha256);
  });

  it("v0.29.0 VTK Legacy ASCII medical surface/volume de-identification, MCP tool, and CLI", () => {
    const sampleText = buildSampleVtkText();
    const sampleBytes = buildSampleVtkBytes();
    expect(isVtkText(sampleText)).toBe(true);
    expect(isVtkBytes(sampleBytes)).toBe(true);
    expect(isVtkText("not-a-vtk-file\n")).toBe(false);

    const hdr = inspectVtk(sampleBytes);
    expect(hdr.format).toBe("vtk");
    expect(hdr.vtkVersion).toBe("4.2");
    expect(hdr.encoding).toBe("ASCII");
    expect(hdr.datasetType).toBe("POLYDATA");
    expect(hdr.pointsCount).toBe(4);
    expect(hdr.geometrySha256).toMatch(/^[0-9a-f]{64}$/);
    expect(hdr.metadataKeys.PatientName).toBe("Elena Vance");

    const beforeScan = scanVtk(sampleBytes);
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.score).toBeLessThan(70);
    expect(beforeScan.findings.some((f) => f.field === "HeaderTitleLine2")).toBe(true);
    expect(beforeScan.findings.some((f) => f.field === "PatientName")).toBe(true);
    expect(beforeScan.findings.some((f) => f.field === "PatientAge")).toBe(true);

    const cleanBasic = deidentifyVtk(sampleBytes, { profile: "basic", secret: "vtk-test" });
    expect(cleanBasic.scoreAfter).toBe(100);
    expect(cleanBasic.gradeAfter).toBe("A+");
    expect(cleanBasic.geometryPreserved).toBe(true);
    expect(cleanBasic.geometrySha256).toBe(hdr.geometrySha256);
    expect(cleanBasic.redactedFields).toBeGreaterThanOrEqual(8);
    expect(cleanBasic.outputText).not.toContain("Elena Vance");
    expect(cleanBasic.outputText).not.toContain("MRN-193402");
    expect(cleanBasic.outputText).not.toContain("Dr. Marcus Bell");
    expect(cleanBasic.outputText).toContain("# PatientAge: 90+");
    expect(cleanBasic.outputText).toContain("DATASET POLYDATA");
    expect(cleanBasic.outputText).toContain("POLYGONS 1 5");

    const shifted = deidentifyVtk(sampleBytes, {
      profile: "retain-dates-shifted",
      secret: "vtk-shift-key",
    });
    expect(shifted.scoreAfter).toBeGreaterThan(beforeScan.score);
    expect(shifted.geometryPreserved).toBe(true);
    const shiftedInspect = inspectVtk(shifted.outputBytes);
    expect(shiftedInspect.metadataKeys.StudyDate).not.toBe("20250314");
    expect(shiftedInspect.metadataKeys.StudyDate).not.toBe("19000101");
    expect(shiftedInspect.metadataKeys.StudyDate).toMatch(/^\d{8}$/);

    // MCP dicomguard_vtk tool
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 290,
      method: "tools/call",
      params: {
        name: "dicomguard_vtk",
        arguments: {
          text: sampleText,
          profile: "basic",
          secret: "mcp-vtk",
        },
      },
    });
    const mcpParsed = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      gradeAfter: string;
      geometryPreserved: boolean;
      geometrySha256: string;
      redactedFields: number;
      outputText: string;
      cleanBase64: string;
    };
    expect(mcpParsed.scoreAfter).toBe(100);
    expect(mcpParsed.gradeAfter).toBe("A+");
    expect(mcpParsed.geometryPreserved).toBe(true);
    expect(mcpParsed.geometrySha256).toBe(hdr.geometrySha256);
    expect(mcpParsed.redactedFields).toBeGreaterThanOrEqual(8);
    expect(mcpParsed.outputText).not.toContain("Elena Vance");
    expect(mcpParsed.cleanBase64.length).toBeGreaterThan(20);

    // Built CLI E2E: sample --preset vtk + vtk --scan-only + vtk -o
    const tmpDir = makeTempDir("dg-vtk-");
    const cliPath = path.resolve("dist/cli.cjs");
    const sampleVtk = path.join(tmpDir, "cardiac.vtk");
    const outVtk = path.join(tmpDir, "cardiac.safe.vtk");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "vtk", "-o", sampleVtk], {
      encoding: "utf8",
    });
    expect(fs.existsSync(sampleVtk)).toBe(true);

    let scanExit = 0;
    try {
      execFileSync(process.execPath, [cliPath, "vtk", sampleVtk, "--scan-only"], {
        encoding: "utf8",
      });
    } catch (err) {
      scanExit = (err as { status?: number }).status ?? 0;
    }
    expect(scanExit).toBe(1);

    execFileSync(process.execPath, [cliPath, "vtk", sampleVtk, "-o", outVtk, "--json"], {
      encoding: "utf8",
    });
    const outBytes = new Uint8Array(fs.readFileSync(outVtk));
    expect(scanVtk(outBytes).score).toBe(100);
    expect(inspectVtk(outBytes).geometrySha256).toBe(hdr.geometrySha256);
    expect(inspectVtk(outBytes).pointsCount).toBe(4);
  });

  it("v0.30.0 ASCII & Binary STL 3D surgical mesh de-identification, MCP tool, and CLI", () => {
    const asciiText = buildSampleStlText();
    const asciiBytes = buildSampleStlBytes("ascii");
    const binBytes = buildSampleStlBytes("binary");
    expect(isAsciiStlText(asciiText)).toBe(true);
    expect(isStlBytes(asciiBytes)).toBe(true);
    expect(isStlBytes(binBytes)).toBe(true);
    expect(isAsciiStlText("not-an-stl\n")).toBe(false);

    const asciiHdr = inspectStl(asciiBytes);
    expect(asciiHdr.format).toBe("stl");
    expect(asciiHdr.encoding).toBe("ASCII");
    expect(asciiHdr.triangleCount).toBe(1);
    expect(asciiHdr.metadataKeys.PatientName).toBe("Elena Vance");

    const binHdr = inspectStl(binBytes);
    expect(binHdr.encoding).toBe("BINARY");
    expect(binHdr.triangleCount).toBe(1);

    const beforeAscii = scanStl(asciiBytes);
    expect(beforeAscii.compliant).toBe(false);
    expect(beforeAscii.findings.some((f) => f.field === "SolidBannerLine1")).toBe(true);
    expect(beforeAscii.findings.some((f) => f.field === "PatientAge")).toBe(true);

    const cleanAscii = deidentifyStl(asciiBytes, { profile: "basic", secret: "stl-ascii" });
    expect(cleanAscii.scoreAfter).toBe(100);
    expect(cleanAscii.gradeAfter).toBe("A+");
    expect(cleanAscii.meshPreserved).toBe(true);
    expect(cleanAscii.meshSha256).toBe(asciiHdr.meshSha256);
    expect(cleanAscii.outputText).not.toContain("Elena");
    expect(cleanAscii.outputText).not.toContain("STL-MRN-193402");
    expect(cleanAscii.outputText).toContain("; PatientAge: 90+");
    expect(cleanAscii.outputText).toContain("facet normal 0.0 0.0 1.0");

    const cleanBin = deidentifyStl(binBytes, { profile: "basic", secret: "stl-bin" });
    expect(cleanBin.encoding).toBe("BINARY");
    expect(cleanBin.scoreAfter).toBe(100);
    expect(cleanBin.meshPreserved).toBe(true);
    expect(cleanBin.meshSha256).toBe(binHdr.meshSha256);
    expect(inspectStl(cleanBin.outputBytes).headerBanner).toContain("Anonymized STL medical mesh");

    // MCP dicomguard_stl (30th tool)
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 300,
      method: "tools/call",
      params: {
        name: "dicomguard_stl",
        arguments: {
          text: asciiText,
          profile: "basic",
          secret: "mcp-stl",
        },
      },
    });
    const mcpParsed = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      gradeAfter: string;
      meshPreserved: boolean;
      meshSha256: string;
      outputText: string;
      cleanBase64: string;
    };
    expect(mcpParsed.scoreAfter).toBe(100);
    expect(mcpParsed.gradeAfter).toBe("A+");
    expect(mcpParsed.meshPreserved).toBe(true);
    expect(mcpParsed.meshSha256).toBe(asciiHdr.meshSha256);
    expect(mcpParsed.outputText).not.toContain("Elena");

    // CLI E2E: sample --preset stl + stl --scan-only + stl -o
    const tmpDir = makeTempDir("dg-stl-");
    const cliPath = path.resolve("dist/cli.cjs");
    const sampleStl = path.join(tmpDir, "implant.stl");
    const outStl = path.join(tmpDir, "implant.safe.stl");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "stl", "-o", sampleStl], {
      encoding: "utf8",
    });
    expect(fs.existsSync(sampleStl)).toBe(true);

    let scanExit = 0;
    try {
      execFileSync(process.execPath, [cliPath, "stl", sampleStl, "--scan-only"], {
        encoding: "utf8",
      });
    } catch (err) {
      scanExit = (err as { status?: number }).status ?? 0;
    }
    expect(scanExit).toBe(1);

    execFileSync(process.execPath, [cliPath, "stl", sampleStl, "-o", outStl, "--json"], {
      encoding: "utf8",
    });
    const outBytes = new Uint8Array(fs.readFileSync(outStl));
    expect(scanStl(outBytes).score).toBe(100);
    expect(inspectStl(outBytes).meshSha256).toBe(asciiHdr.meshSha256);
    expect(inspectStl(outBytes).triangleCount).toBe(1);
  });

  it("v0.31.0 Stanford PLY 3D surgical mesh de-identification, MCP tool, and CLI", () => {
    const plyText = buildSamplePlyText();
    const plyBytes = buildSamplePlyBytes();
    expect(isPlyText(plyText)).toBe(true);
    expect(isPlyBytes(plyBytes)).toBe(true);
    expect(isPlyText("not-a-ply\n")).toBe(false);

    const hdr = inspectPly(plyBytes);
    expect(hdr.format).toBe("ply");
    expect(hdr.plyFormat).toBe("ascii 1.0");
    expect(hdr.vertexCount).toBe(3);
    expect(hdr.faceCount).toBe(1);
    expect(hdr.metadataKeys.PatientName).toBe("Elena Vance");

    const beforeScan = scanPly(plyBytes);
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.findings.some((f) => f.field === "HeaderComment")).toBe(true);
    expect(beforeScan.findings.some((f) => f.field === "PatientAge")).toBe(true);

    const cleanBasic = deidentifyPly(plyBytes, { profile: "basic", secret: "ply-test" });
    expect(cleanBasic.scoreAfter).toBe(100);
    expect(cleanBasic.gradeAfter).toBe("A+");
    expect(cleanBasic.meshPreserved).toBe(true);
    expect(cleanBasic.meshSha256).toBe(hdr.meshSha256);
    expect(cleanBasic.outputText).not.toContain("Elena");
    expect(cleanBasic.outputText).not.toContain("PLY-MRN-193402");
    expect(cleanBasic.outputText).toContain("comment PatientAge: 90+");
    expect(cleanBasic.outputText).toContain("element vertex 3");

    const shifted = deidentifyPly(plyBytes, {
      profile: "retain-dates-shifted",
      secret: "ply-shift-key",
    });
    expect(shifted.scoreAfter).toBeGreaterThan(beforeScan.score);
    expect(shifted.meshPreserved).toBe(true);
    expect(inspectPly(shifted.outputBytes).metadataKeys.StudyDate).not.toBe("20250314");

    // MCP dicomguard_ply tool (31st tool)
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 310,
      method: "tools/call",
      params: {
        name: "dicomguard_ply",
        arguments: {
          text: plyText,
          profile: "basic",
          secret: "mcp-ply",
        },
      },
    });
    const mcpParsed = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      gradeAfter: string;
      meshPreserved: boolean;
      meshSha256: string;
      outputText: string;
      cleanBase64: string;
    };
    expect(mcpParsed.scoreAfter).toBe(100);
    expect(mcpParsed.gradeAfter).toBe("A+");
    expect(mcpParsed.meshPreserved).toBe(true);
    expect(mcpParsed.meshSha256).toBe(hdr.meshSha256);
    expect(mcpParsed.outputText).not.toContain("Elena");

    // CLI E2E: sample --preset ply + ply --scan-only + ply -o
    const tmpDir = makeTempDir("dg-ply-");
    const cliPath = path.resolve("dist/cli.cjs");
    const samplePly = path.join(tmpDir, "mesh.ply");
    const outPly = path.join(tmpDir, "mesh.safe.ply");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "ply", "-o", samplePly], {
      encoding: "utf8",
    });
    expect(fs.existsSync(samplePly)).toBe(true);

    let scanExit = 0;
    try {
      execFileSync(process.execPath, [cliPath, "ply", samplePly, "--scan-only"], {
        encoding: "utf8",
      });
    } catch (err) {
      scanExit = (err as { status?: number }).status ?? 0;
    }
    expect(scanExit).toBe(1);

    execFileSync(process.execPath, [cliPath, "ply", samplePly, "-o", outPly, "--json"], {
      encoding: "utf8",
    });
    const plyOutBytes = new Uint8Array(fs.readFileSync(outPly));
    expect(scanPly(plyOutBytes).score).toBe(100);
    expect(inspectPly(plyOutBytes).meshSha256).toBe(hdr.meshSha256);
    expect(inspectPly(plyOutBytes).vertexCount).toBe(3);
  });

  it("v0.32.0 Wavefront OBJ 3D surgical mesh de-identification, MCP tool, and CLI", () => {
    const objText = buildSampleObjText();
    const objBytes = buildSampleObjBytes();
    expect(isObjText(objText)).toBe(true);
    expect(isObjBytes(objBytes)).toBe(true);
    expect(isObjText("not-an-obj\n")).toBe(false);

    const hdr = inspectObjBytes(objBytes);
    expect(hdr.format).toBe("obj");
    expect(hdr.vertexCount).toBe(4);
    expect(hdr.normalCount).toBe(1);
    expect(hdr.faceCount).toBe(2);
    expect(hdr.metadataKeys.PatientName).toBe("Elena Vance");
    expect(hdr.objectNames).toEqual(["Patient_Elena_Vance_Cranium"]);

    const beforeScan = scanObjBytes(objBytes);
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.findings.some((f) => f.field === "ObjectName")).toBe(true);
    expect(beforeScan.findings.some((f) => f.field === "mtllib")).toBe(true);
    expect(beforeScan.findings.some((f) => f.field === "PatientAge")).toBe(true);

    const cleanBasic = deidentifyObjBytes(objBytes, { profile: "basic", secret: "obj-test" });
    expect(cleanBasic.scoreAfter).toBe(100);
    expect(cleanBasic.gradeAfter).toBe("A+");
    expect(cleanBasic.meshPreserved).toBe(true);
    expect(cleanBasic.meshSha256).toBe(hdr.meshSha256);
    expect(cleanBasic.outputText).not.toContain("Elena");
    expect(cleanBasic.outputText).not.toContain("OBJ-MRN-193402");
    expect(cleanBasic.outputText).not.toContain("C:\\Users\\mbell");
    expect(cleanBasic.outputText).toContain("# PatientAge: 90+");
    expect(cleanBasic.outputText).toContain("v 12.5000 0.0000 0.0000");

    const shifted = deidentifyObjBytes(objBytes, {
      profile: "retain-dates-shifted",
      secret: "obj-shift-key",
    });
    expect(shifted.scoreAfter).toBeGreaterThan(beforeScan.score);
    expect(shifted.meshPreserved).toBe(true);
    expect(inspectObjBytes(shifted.outputBytes).metadataKeys.StudyDate).not.toBe("20250412");

    // MCP dicomguard_obj tool (32nd tool)
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 320,
      method: "tools/call",
      params: {
        name: "dicomguard_obj",
        arguments: {
          text: objText,
          profile: "basic",
          secret: "mcp-obj",
        },
      },
    });
    const mcpParsed = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      gradeAfter: string;
      meshPreserved: boolean;
      meshSha256: string;
      outputText: string;
      cleanBase64: string;
    };
    expect(mcpParsed.scoreAfter).toBe(100);
    expect(mcpParsed.gradeAfter).toBe("A+");
    expect(mcpParsed.meshPreserved).toBe(true);
    expect(mcpParsed.meshSha256).toBe(hdr.meshSha256);
    expect(mcpParsed.outputText).not.toContain("Elena");

    // CLI E2E: sample --preset obj + obj --scan-only + obj -o
    const tmpDir = makeTempDir("dg-obj-");
    const cliPath = path.resolve("dist/cli.cjs");
    const sampleObj = path.join(tmpDir, "mesh.obj");
    const outObj = path.join(tmpDir, "mesh.safe.obj");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "obj", "-o", sampleObj], {
      encoding: "utf8",
    });
    expect(fs.existsSync(sampleObj)).toBe(true);

    let scanExit = 0;
    try {
      execFileSync(process.execPath, [cliPath, "obj", sampleObj, "--scan-only"], {
        encoding: "utf8",
      });
    } catch (err) {
      scanExit = (err as { status?: number }).status ?? 0;
    }
    expect(scanExit).toBe(1);

    execFileSync(process.execPath, [cliPath, "obj", sampleObj, "-o", outObj, "--json"], {
      encoding: "utf8",
    });
    const objOutBytes = new Uint8Array(fs.readFileSync(outObj));
    expect(scanObjBytes(objOutBytes).score).toBe(100);
    expect(inspectObjBytes(objOutBytes).meshSha256).toBe(hdr.meshSha256);
    expect(inspectObjBytes(objOutBytes).vertexCount).toBe(4);
  });

  it("v0.33.0 TrackVis (.trk) DTI tractography de-identification, MCP tool, and CLI", () => {
    const trkBytes = buildSampleTrkBytes();
    expect(isTrkBytes(trkBytes)).toBe(true);
    expect(isTrkBytes(new Uint8Array([1, 2, 3, 4]))).toBe(false);

    const hdr = inspectTrkBytes(trkBytes);
    expect(hdr.format).toBe("trk");
    expect(hdr.hdrSize).toBe(1000);
    expect(hdr.nCount).toBe(1);
    expect(hdr.dim).toEqual([128, 128, 64]);
    expect(hdr.metadataKeys.PatientName).toBe("Elena Vance");

    const beforeScan = scanTrkBytes(trkBytes);
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.findings.some((f) => f.field === "PatientAge")).toBe(true);
    expect(beforeScan.findings.some((f) => f.field === "SourceFile")).toBe(true);

    const cleanBasic = deidentifyTrkBytes(trkBytes, { profile: "basic", secret: "trk-test" });
    expect(cleanBasic.scoreAfter).toBe(100);
    expect(cleanBasic.gradeAfter).toBe("A+");
    expect(cleanBasic.streamlinesPreserved).toBe(true);
    expect(cleanBasic.streamlineSha256).toBe(hdr.streamlineSha256);
    const afterHdr = inspectTrkBytes(cleanBasic.outputBytes);
    expect(afterHdr.metadataKeys.PatientName).toBe("[REDACTED]");
    expect(afterHdr.metadataKeys.PatientAge).toBe("90+");
    expect(afterHdr.nCount).toBe(1);

    const shifted = deidentifyTrkBytes(trkBytes, {
      profile: "retain-dates-shifted",
      secret: "trk-shift-key",
    });
    expect(shifted.scoreAfter).toBeGreaterThan(beforeScan.score);
    expect(shifted.streamlinesPreserved).toBe(true);
    expect(inspectTrkBytes(shifted.outputBytes).metadataKeys.StudyDate).not.toBe("20250412");

    // MCP dicomguard_trk tool (33rd tool)
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 330,
      method: "tools/call",
      params: {
        name: "dicomguard_trk",
        arguments: {
          base64: bytesToBase64(trkBytes),
          profile: "basic",
          secret: "mcp-trk",
        },
      },
    });
    const mcpParsed = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      gradeAfter: string;
      streamlinesPreserved: boolean;
      streamlineSha256: string;
      cleanBase64: string;
    };
    expect(mcpParsed.scoreAfter).toBe(100);
    expect(mcpParsed.gradeAfter).toBe("A+");
    expect(mcpParsed.streamlinesPreserved).toBe(true);
    expect(mcpParsed.streamlineSha256).toBe(hdr.streamlineSha256);

    // CLI E2E: sample --preset trk + trk --scan-only + trk -o
    const tmpDir = makeTempDir("dg-trk-");
    const cliPath = path.resolve("dist/cli.cjs");
    const sampleTrk = path.join(tmpDir, "tract.trk");
    const outTrk = path.join(tmpDir, "tract.safe.trk");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "trk", "-o", sampleTrk], {
      encoding: "utf8",
    });
    expect(fs.existsSync(sampleTrk)).toBe(true);

    let scanExit = 0;
    try {
      execFileSync(process.execPath, [cliPath, "trk", sampleTrk, "--scan-only"], {
        encoding: "utf8",
      });
    } catch (err) {
      scanExit = (err as { status?: number }).status ?? 0;
    }
    expect(scanExit).toBe(1);

    execFileSync(process.execPath, [cliPath, "trk", sampleTrk, "-o", outTrk, "--json"], {
      encoding: "utf8",
    });
    const trkOutBytes = new Uint8Array(fs.readFileSync(outTrk));
    expect(scanTrkBytes(trkOutBytes).score).toBe(100);
    expect(inspectTrkBytes(trkOutBytes).streamlineSha256).toBe(hdr.streamlineSha256);
    expect(inspectTrkBytes(trkOutBytes).nCount).toBe(1);
  });

  it("v0.34.0 MRtrix3 binary tractography (.tck) de-identification, MCP tool, and CLI", () => {
    const tckBytes = buildSampleTckBytes();
    expect(isTckBytes(tckBytes)).toBe(true);
    expect(isTckText(buildSampleTckText())).toBe(true);

    const hdr = inspectTck(tckBytes);
    expect(hdr.format).toBe("tck");
    expect(hdr.datatype).toBe("Float32LE");
    expect(hdr.count).toBe(1);
    expect(hdr.totalCount).toBe(1);
    expect(hdr.method).toBe("iFOD2");
    expect(hdr.streamlineByteLength).toBe(48);

    const beforeScan = scanTck(tckBytes, "basic");
    expect(beforeScan.compliant).toBe(false);
    expect(beforeScan.score).toBeLessThan(80);
    expect(beforeScan.findings.some((f) => f.kind === "command-history")).toBe(true);
    expect(beforeScan.findings.some((f) => f.kind === "file-path")).toBe(true);

    const clean = deidentifyTck(tckBytes, { profile: "basic", secret: "tck-test-key" });
    expect(clean.scoreAfter).toBe(100);
    expect(clean.gradeAfter).toBe("A+");
    expect(clean.streamlinesPreserved).toBe(true);
    expect(clean.geometryPreserved).toBe(true);
    expect(clean.dataOffsetValid).toBe(true);
    expect(clean.streamlineSha256).toBe(hdr.streamlineSha256);

    const afterHdr = inspectTck(clean.outputBytes);
    expect(afterHdr.patientName).toBe("ANONYMOUS");
    expect(afterHdr.keyValues.patientbirthDate ?? afterHdr.keyValues.patientbirthdate).toBe(
      "[REDACTED]",
    );
    expect(afterHdr.keyValues.studyinstanceuid).toMatch(/^2\.25\.\d+$/);
    expect(afterHdr.streamlineOffset).toBe(afterHdr.headerByteLength);

    // Idempotency
    const second = deidentifyTck(clean.outputBytes, { profile: "basic", secret: "tck-test-key" });
    expect(second.findings.length).toBe(0);
    expect(second.streamlineSha256).toBe(hdr.streamlineSha256);

    // retain-dates-shifted caps >89 DOB to 19000101 and shifts StudyDate
    const shifted = deidentifyTck(tckBytes, {
      profile: "retain-dates-shifted",
      secret: "tck-shift-key",
    });
    const shiftedHdr = inspectTck(shifted.outputBytes);
    expect(shifted.streamlinesPreserved).toBe(true);
    expect(shiftedHdr.keyValues.patientbirthdate).toBe("19000101");
    expect(shiftedHdr.studyDate).not.toBe("20250412");

    // MCP dicomguard_tck tool (34th tool)
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 340,
      method: "tools/call",
      params: {
        name: "dicomguard_tck",
        arguments: {
          base64: bytesToBase64(tckBytes),
          profile: "basic",
          secret: "mcp-tck",
        },
      },
    });
    const mcpParsed = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as {
      scoreAfter: number;
      gradeAfter: string;
      streamlinesPreserved: boolean;
      dataOffsetValid: boolean;
      streamlineSha256: string;
    };
    expect(mcpParsed.scoreAfter).toBe(100);
    expect(mcpParsed.gradeAfter).toBe("A+");
    expect(mcpParsed.streamlinesPreserved).toBe(true);
    expect(mcpParsed.dataOffsetValid).toBe(true);
    expect(mcpParsed.streamlineSha256).toBe(hdr.streamlineSha256);

    // CLI E2E: sample --preset tck + tck --scan-only + tck -o
    const tmpDir = makeTempDir("dg-tck-");
    const cliPath = path.resolve("dist/cli.cjs");
    const sampleTck = path.join(tmpDir, "cst.tck");
    const outTck = path.join(tmpDir, "cst.safe.tck");

    execFileSync(process.execPath, [cliPath, "sample", "--preset", "tck", "-o", sampleTck], {
      encoding: "utf8",
    });
    expect(fs.existsSync(sampleTck)).toBe(true);

    let scanExit = 0;
    try {
      execFileSync(process.execPath, [cliPath, "tck", sampleTck, "--scan-only"], {
        encoding: "utf8",
      });
    } catch (err) {
      scanExit = (err as { status?: number }).status ?? 0;
    }
    expect(scanExit).toBe(1);

    execFileSync(process.execPath, [cliPath, "tck", sampleTck, "-o", outTck, "--json"], {
      encoding: "utf8",
    });
    const tckOutBytes = new Uint8Array(fs.readFileSync(outTck));
    expect(scanTck(tckOutBytes).score).toBe(100);
    expect(inspectTck(tckOutBytes).streamlineSha256).toBe(hdr.streamlineSha256);
    expect(inspectTck(tckOutBytes).count).toBe(1);
  });
});
