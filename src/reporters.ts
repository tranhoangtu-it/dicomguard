import type { DicomTagRule, MultiDicomScanReport } from "./types.js";

function escapeMdCell(value: string): string {
  return value.replaceAll("|", "\\|").replaceAll("\r", "").replaceAll("\n", " ");
}

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function sarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function formatDicomScanJson(report: MultiDicomScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatDicomScanSarif(
  report: MultiDicomScanReport,
  rules: readonly DicomTagRule[],
): string {
  const sarifRules = [
    ...rules.map((r) => ({
      id: `dicom-${r.tag.replace(",", "-")}`,
      name: r.name,
      shortDescription: { text: `(${r.tag}) ${r.name} [${r.vr}] — ${r.regulationRef}` },
      fullDescription: { text: r.description },
      defaultConfiguration: { level: sarifLevel(r.severity) },
    })),
    {
      id: "dicom-private-tag",
      name: "Odd-Group Private Tag",
      shortDescription: { text: "DICOM PS3.15 private attribute leak risk" },
      fullDescription: { text: "Private tags in odd groups can harbor hidden vendor PHI." },
      defaultConfiguration: { level: "error" as const },
    },
    {
      id: "dicom-0028-0301",
      name: "BurnedInAnnotation",
      shortDescription: { text: "(0028,0301) BurnedInAnnotation=YES" },
      fullDescription: { text: "Rasterized pixel buffer contains burned-in patient annotations." },
      defaultConfiguration: { level: "error" as const },
    },
  ];

  const results: Array<Record<string, unknown>> = [];
  for (const fileRes of report.files) {
    for (const f of fileRes.findings) {
      const ruleId = f.isPrivate ? "dicom-private-tag" : `dicom-${f.tag.replace(",", "-")}`;
      results.push({
        ruleId,
        level: sarifLevel(f.severity),
        message: {
          text: `(${f.tag}) ${f.tagName} [${f.action}] (${f.maskedValue}) — ${f.regulationRef}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: fileRes.file },
              region: { startLine: 1, startColumn: 1 },
            },
          },
        ],
      });
    }
  }

  return JSON.stringify(
    {
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "dicomguard",
              version: report.version,
              informationUri: "https://github.com/tranhoangtu-it/dicomguard",
              rules: sarifRules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

export function formatDicomScanMarkdown(
  report: MultiDicomScanReport,
  options: { summaryOnly?: boolean } = {},
): string {
  const lines: string[] = [
    "## dicomguard NEMA PS3.15 Confidentiality Scan Report",
    "",
    `- **Profile:** \`${escapeMdCell(report.profile)}\``,
    `- **Confidentiality Score:** \`${report.score}/100\` (\`${report.grade}\`)`,
    `- **DICOM Files Scanned:** \`${report.filesScanned}\``,
    `- **Total Tag / Burned-In Findings:** \`${report.totalFindings}\` (critical: \`${report.bySeverity.critical}\`, high: \`${report.bySeverity.high}\`, medium: \`${report.bySeverity.medium}\`, low: \`${report.bySeverity.low}\`)`,
    "",
  ];

  if (options.summaryOnly) {
    return `${lines.join("\n")}\n`;
  }

  if (report.totalFindings === 0) {
    lines.push("_No unredacted DICOM PHI or odd-group private tags detected._", "");
    return `${lines.join("\n")}\n`;
  }

  lines.push(
    "| File | Tag | Name | VR | Action | Severity | Masked Preview | Regulation |",
    "|---|---|---|---|---|---|---|---|",
  );
  for (const fileRes of report.files) {
    for (const f of fileRes.findings) {
      lines.push(
        `| \`${escapeMdCell(fileRes.file)}\` | \`(${f.tag})\` | ${escapeMdCell(f.tagName)} | \`${f.vr}\` | \`${f.action}\` | \`${f.severity}\` | \`${escapeMdCell(f.maskedValue)}\` | ${escapeMdCell(f.regulationRef)} |`,
      );
    }
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}

export function formatDicomScanJunit(report: MultiDicomScanReport): string {
  const cases: string[] = [];
  for (const fileRes of report.files) {
    if (fileRes.findings.length === 0) {
      cases.push(
        `    <testcase classname="dicomguard.${escapeXml(fileRes.modality)}" name="${escapeXml(fileRes.file)}" />`,
      );
      continue;
    }
    const details = fileRes.findings
      .map(
        (f) =>
          `[${f.severity.toUpperCase()}] (${f.tag}) ${f.tagName} (${f.maskedValue}) — ${f.regulationRef}`,
      )
      .join("\n");
    cases.push(
      `    <testcase classname="dicomguard.${escapeXml(fileRes.modality)}" name="${escapeXml(fileRes.file)}">\n      <failure message="${escapeXml(`${fileRes.findings.length} DICOM PHI finding(s)`)}" type="DicomPhiLeakage">${escapeXml(details)}</failure>\n    </testcase>`,
    );
  }

  const failures = report.files.filter((f) => f.findings.length > 0).length;
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="dicomguard" tests="${report.filesScanned}" failures="${failures}" timestamp="${escapeXml(report.scannedAt)}">`,
    "  <properties>",
    `    <property name="dicomguard.version" value="${escapeXml(report.version)}" />`,
    `    <property name="dicomguard.profile" value="${escapeXml(report.profile)}" />`,
    `    <property name="dicomguard.score" value="${report.score}" />`,
    "  </properties>",
    ...cases,
    "</testsuite>",
    "",
  ].join("\n");
}

export function formatDicomBadgeUrl(score: number, profile: string): string {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const color =
    clamped >= 95 ? "10B981" : clamped >= 80 ? "38BDF8" : clamped >= 60 ? "F59E0B" : "EF4444";
  const safeProfile = encodeURIComponent(profile.replaceAll("-", "_").replaceAll(" ", "_"));
  return `https://img.shields.io/badge/DICOM_PS3.15-${clamped}%2F100_${safeProfile}-${color}`;
}

export function formatDicomBadgeMarkdown(score: number, profile: string): string {
  const url = formatDicomBadgeUrl(score, profile);
  return `[![NEMA PS3.15 Protected](${url})](https://github.com/tranhoangtu-it/dicomguard)`;
}
