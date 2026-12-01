import { decodeDicomText } from "./dicom-binary.js";
import type { BurnedInRiskReport, BurnedInRiskSignal, ParsedDicom } from "./types.js";

const HIGH_RISK_MODALITIES = new Set(["US", "SC", "ES", "XC", "XA", "RF"]);

function getTagText(parsed: ParsedDicom, tag: string): string {
  const el = parsed.elements.find((item) => item.tag === tag);
  return el ? decodeDicomText(el.rawValue, el.vr).trim() : "";
}

/**
 * Evaluates likelihood of patient PHI being rasterized inside pixel/overlay buffers.
 */
export function assessBurnedInRisk(parsed: ParsedDicom): BurnedInRiskReport {
  const modality = getTagText(parsed, "0008,0060").toUpperCase() || "UNKNOWN";
  const imageType = getTagText(parsed, "0008,0008").toUpperCase();
  const burnedIn = getTagText(parsed, "0028,0301").toUpperCase() || "UNSPECIFIED";
  const hasUsRegions = parsed.elements.some((el) => el.tag === "0018,6011");
  const hasOverlayData = parsed.elements.some(
    (el) => (el.group & 0xff00) === 0x6000 && el.element === 0x3000,
  );

  const signals: BurnedInRiskSignal[] = [];

  if (burnedIn === "YES") {
    signals.push({
      code: "burned-in-annotation-yes",
      severity: "critical",
      detail: "(0028,0301) BurnedInAnnotation is YES — pixels likely contain patient identifiers.",
    });
  }

  if (hasOverlayData) {
    signals.push({
      code: "dicom-overlay-plane",
      severity: "high",
      detail:
        "(60xx,3000) OverlayData bitmap plane present; may overlay patient text or annotations.",
    });
  }

  if (HIGH_RISK_MODALITIES.has(modality)) {
    signals.push({
      code: "burned-in-prone-modality",
      severity: modality === "SC" || modality === "US" ? "high" : "medium",
      detail: `Modality ${modality} frequently burns patient name, DOB, or timestamps onto raster pixels.`,
    });
  }

  if (imageType.includes("SECONDARY") || imageType.includes("SCREEN")) {
    signals.push({
      code: "secondary-capture-image",
      severity: "high",
      detail: `ImageType '${imageType}' indicates Secondary Capture / Screen Save prone to burned-in labels.`,
    });
  }

  if (hasUsRegions) {
    signals.push({
      code: "ultrasound-region-calibration",
      severity: "low",
      detail:
        "(0018,6011) SequenceOfUltrasoundRegions present (inspect top banner before sharing).",
    });
  }

  let riskLevel: BurnedInRiskReport["riskLevel"] = "none";
  if (
    signals.some((s) => s.severity === "critical") ||
    signals.filter((s) => s.severity === "high").length >= 2
  ) {
    riskLevel = "high";
  } else if (signals.some((s) => s.severity === "high")) {
    riskLevel = "moderate";
  } else if (signals.length > 0) {
    riskLevel = "low";
  }

  return {
    riskLevel,
    modality,
    burnedInAnnotation: burnedIn,
    signals,
  };
}
