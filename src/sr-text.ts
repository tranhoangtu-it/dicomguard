import { shiftDicomDate } from "./crypto-lite.js";
import type { DicomProfile } from "./types.js";

export interface SrNarrativeScrubOptions {
  profile: DicomProfile;
  shiftDays: number;
  capAgeOver89: boolean;
  referenceYear: number;
}

export interface SrNarrativeScrubResult {
  scrubbed: string;
  matchedLabels: string[];
}

function shiftIsoCalendarText(
  isoDate: string,
  options: SrNarrativeScrubOptions,
  isBirthDate: boolean,
): string {
  const m = isoDate.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return "[REDACTED_DATE]";
  const compact = `${m[1]}${m[2]}${m[3]}`;
  const shiftedCompact = shiftDicomDate(
    compact,
    options.shiftDays,
    isBirthDate,
    options.referenceYear,
    options.capAgeOver89,
  );
  if (/^\d{8}$/.test(shiftedCompact)) {
    return `${shiftedCompact.slice(0, 4)}-${shiftedCompact.slice(4, 6)}-${shiftedCompact.slice(6, 8)}`;
  }
  return shiftedCompact;
}

/**
 * Scrubs free-text PHI (patient/clinician names, MRNs, emails, phones, SSNs, dates) inside
 * DICOM Structured Report `TextValue` (`0040,A160`), `PatientComments` (`0010,4000`), and
 * `StudyComments` (`0032,4000`) while keeping radiology measurements (e.g., `14.2 mm`, `SUVmax 6.4`) intact.
 */
export function scrubDicomNarrativeText(
  text: string,
  options: SrNarrativeScrubOptions,
): SrNarrativeScrubResult {
  let scrubbed = text;
  const labels = new Set<string>();

  const applyReplace = (
    regex: RegExp,
    label: string,
    replacer: string | ((...args: string[]) => string),
  ): void => {
    const next =
      typeof replacer === "string"
        ? scrubbed.replace(regex, replacer)
        : scrubbed.replace(regex, replacer);
    if (next !== scrubbed) {
      scrubbed = next;
      labels.add(label);
    }
  };

  applyReplace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "email", "[REDACTED_EMAIL]");
  applyReplace(/\b\d{3}-\d{2}-\d{4}\b/g, "ssn", "[REDACTED_SSN]");
  applyReplace(
    /\b(?:MRN|Medical\s+Record(?:\s+No\.?)?|MA_BN)\s*[:=#-]?\s*[A-Za-z0-9-]{4,}\b/gi,
    "mrn",
    "[REDACTED_MRN]",
  );
  applyReplace(/\bACC-[A-Za-z0-9-]{3,}\b/gi, "accession", "[REDACTED_ACCESSION]");
  applyReplace(
    /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3,4}[\s.-]\d{3,4}\b/g,
    "phone",
    "[REDACTED_PHONE]",
  );
  applyReplace(
    /\b(Patient|Subject|Pt)\s*:\s*([A-Z][a-zA-Z'’-]+(?:,\s*[A-Z][a-zA-Z'’-]+|(?:\s+[A-Z][a-zA-Z'’-]+)){0,3})/g,
    "patient-name",
    (_full, prefix: string) => `${prefix}: ANONYMOUS`,
  );
  applyReplace(
    /\bDr\.?\s+[A-Z][a-zA-Z'’-]+(?:\s+[A-Z][a-zA-Z'’-]+){0,2}/g,
    "clinician",
    "Dr. ANONYMOUS",
  );

  applyReplace(
    /\b(DOB\s*[:=#]?\s*)?(\d{4}-\d{2}-\d{2})\b/gi,
    "date",
    (_full, dobPrefix: string | undefined, isoDate: string) => {
      const prefix = dobPrefix ?? "";
      const isBirth = Boolean(dobPrefix);
      if (options.profile === "retain-dates-shifted") {
        return `${prefix}${shiftIsoCalendarText(isoDate, options, isBirth)}`;
      }
      return `${prefix}[REDACTED_DATE]`;
    },
  );

  return {
    scrubbed,
    matchedLabels: [...labels],
  };
}
