import fs from "node:fs";
import path from "node:path";
import type { DicomProfile } from "./types.js";

const HOOK_START = "# >>> dicomguard-hook >>>";
const HOOK_END = "# <<< dicomguard-hook <<<";

export interface InstallDicomGuardOptions {
  cwd?: string;
  git?: boolean;
  mcp?: boolean;
  dryRun?: boolean;
  profile?: DicomProfile;
}

export interface InstallDicomGuardResult {
  cwd: string;
  dryRun: boolean;
  profile: DicomProfile;
  gitHookPath: string;
  installedGitHook: boolean;
  mcpConfigPath: string;
  installedMcpConfig: boolean;
}

export interface DicomGuardStatus {
  cwd: string;
  gitHookInstalled: boolean;
  mcpConfigured: boolean;
  gitHookPath: string;
  mcpConfigPath: string;
}

function upsertHookBlock(existing: string, block: string): string {
  if (!existing.trim()) return `#!/bin/sh\n\n${block}\n`;
  const startIdx = existing.indexOf(HOOK_START);
  const endIdx = existing.indexOf(HOOK_END);
  if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
    const before = existing.slice(0, startIdx).trimEnd();
    const after = existing.slice(endIdx + HOOK_END.length).trimStart();
    return `${before ? `${before}\n\n` : ""}${block}\n${after ? `\n${after}` : ""}`;
  }
  const normalized = existing.endsWith("\n") ? existing : `${existing}\n`;
  return `${normalized}\n${block}\n`;
}

export function installDicomGuards(
  options: InstallDicomGuardOptions = {},
): InstallDicomGuardResult {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const enableGit = options.git ?? true;
  const enableMcp = options.mcp ?? true;
  const dryRun = options.dryRun ?? false;
  const profile: DicomProfile = options.profile ?? "basic";

  const gitDir = path.join(cwd, ".git");
  const gitHookPath = path.join(gitDir, "hooks", "pre-commit");
  const mcpConfigPath = path.join(cwd, ".mcp.json");

  let installedGitHook = false;
  if (enableGit && fs.existsSync(gitDir)) {
    const existing = fs.existsSync(gitHookPath) ? fs.readFileSync(gitHookPath, "utf-8") : "";
    const block = [
      HOOK_START,
      `npx --no-install dicomguard scan --staged --profile ${profile} --fail-on high`,
      HOOK_END,
    ].join("\n");
    const next = upsertHookBlock(existing, block);
    if (!dryRun) {
      fs.mkdirSync(path.dirname(gitHookPath), { recursive: true });
      fs.writeFileSync(gitHookPath, next, "utf-8");
      try {
        fs.chmodSync(gitHookPath, 0o755);
      } catch {
        // Ignore Windows chmod limits.
      }
    }
    installedGitHook = true;
  }

  let installedMcpConfig = false;
  if (enableMcp) {
    let mcpDoc: Record<string, unknown> = {};
    if (fs.existsSync(mcpConfigPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(mcpConfigPath, "utf-8"));
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          mcpDoc = parsed as Record<string, unknown>;
        }
      } catch {
        mcpDoc = {};
      }
    }
    const servers =
      mcpDoc.mcpServers &&
      typeof mcpDoc.mcpServers === "object" &&
      !Array.isArray(mcpDoc.mcpServers)
        ? { ...(mcpDoc.mcpServers as Record<string, unknown>) }
        : {};
    servers.dicomguard = { command: "npx", args: ["-y", "dicomguard", "mcp"] };
    mcpDoc.mcpServers = servers;
    if (!dryRun) {
      fs.writeFileSync(mcpConfigPath, `${JSON.stringify(mcpDoc, null, 2)}\n`, "utf-8");
    }
    installedMcpConfig = true;
  }

  return {
    cwd,
    dryRun,
    profile,
    gitHookPath,
    installedGitHook,
    mcpConfigPath,
    installedMcpConfig,
  };
}

export function getDicomGuardStatus(cwd = process.cwd()): DicomGuardStatus {
  const absCwd = path.resolve(cwd);
  const gitHookPath = path.join(absCwd, ".git", "hooks", "pre-commit");
  const mcpConfigPath = path.join(absCwd, ".mcp.json");
  const gitHookInstalled =
    fs.existsSync(gitHookPath) && fs.readFileSync(gitHookPath, "utf-8").includes("dicomguard scan");
  let mcpConfigured = false;
  if (fs.existsSync(mcpConfigPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(mcpConfigPath, "utf-8")) as {
        mcpServers?: Record<string, unknown>;
      };
      mcpConfigured = Boolean(parsed?.mcpServers?.dicomguard);
    } catch {
      mcpConfigured = false;
    }
  }
  return { cwd: absCwd, gitHookInstalled, mcpConfigured, gitHookPath, mcpConfigPath };
}
