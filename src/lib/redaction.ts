// When may a redaction report say "Verified"? Kept apart from the UI so tests/
// can hold it to the rule: only when every part was read and nothing is left.
import type { RedactVerification } from "./api";

type Unchecked = RedactVerification["unchecked"];

function pageList(pages: number[]): string {
  const shown = pages.slice(0, 20).map((p) => p + 1).join(", ");
  return pages.length > 20 ? `${shown} and ${pages.length - 20} more` : shown;
}

const REASONS: { [K in keyof Unchecked]: (value: NonNullable<Unchecked[K]>) => string } = {
  pages: (p) => `the text on page ${pageList(p)} could not be read`,
  unplaced_chars: (n) => `${n} character(s) on redacted pages have no position`,
  unplaced_matches: (n) => `${n} sensitive pattern(s) have no position on the page`,
  unplaced_objects: (n) => `${n} item(s) on redacted pages have no position`,
  unplaced_annotations: (n) => `${n} note(s), link(s) or form field(s) on redacted pages have no position`,
  descriptions: (n) => `${n} hidden description(s) for screen readers may repeat what was removed`,
  unreadable_pages: (p) => `what page ${pageList(p)} shows could not be fully read`,
  still_shown: (p) => `a picture or block of content you removed is used more than once and still shows on page ${pageList(p)}`,
  file_error: (e) => `what the file stores could not be checked (${e})`,
};

/** Why the check is incomplete. Empty when it looked at everything. */
export function uncheckedReasons(v: RedactVerification): string[] {
  return Object.entries(v.unchecked)
    .filter(([, value]) => (Array.isArray(value) ? value.length : value))
    .map(([key, value]) => {
      const reason = REASONS[key as keyof Unchecked] as ((value: unknown) => string) | undefined;
      return reason ? reason(value) : `something else could not be checked (${key})`;
    });
}

/** What the check found that should be gone. */
export function leftoverCount(v: RedactVerification): number {
  return v.leftover.length + v.leftover_annotations.length + v.still_stored;
}

export function isVerified(v: RedactVerification): boolean {
  return leftoverCount(v) === 0 && uncheckedReasons(v).length === 0;
}
