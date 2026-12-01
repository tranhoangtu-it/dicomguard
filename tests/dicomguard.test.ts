import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { getDicomGuardStatus, installDicomGuards } from "../src/guard.js";
import {
  APP_VERSION,
  DICOM_CONFIDENTIALITY_RULES,
  buildMultiDicomReport,
  buildSampleDicomBytes,
  bytesToBase64,
  deidentifyDicom,
  deriveDicomUid,
  formatDicomBadgeMarkdown,
  formatDicomScanJson,
  formatDicomScanJunit,
  formatDicomScanMarkdown,
  formatDicomScanSarif,
  handleMcpRequest,
  inspectDicom,
  parseDicomPart10,
  scanDicom,
  sha256HexBytes,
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
  });
});
