import assert from "node:assert/strict";
import { test } from "node:test";
import type { RedactVerification } from "../src/lib/api.ts";
import { isVerified, leftoverCount, uncheckedReasons } from "../src/lib/redaction.ts";

const clean = (): RedactVerification => ({
  regions_checked: 1,
  leftover: [],
  leftover_annotations: [],
  still_stored: 0,
  remaining_matches: [],
  unchecked: {
    pages: [],
    unplaced_chars: 0,
    unplaced_matches: 0,
    unplaced_objects: 0,
    unplaced_annotations: 0,
    descriptions: 0,
    unreadable_pages: [],
    still_shown: [],
    file_error: null,
  },
});

test("verified only when everything was read and nothing is left", () => {
  assert.equal(isVerified(clean()), true);
  assert.deepEqual(uncheckedReasons(clean()), []);
});

test("anything the check could not read means not verified", () => {
  for (const [key, value] of Object.entries(clean().unchecked)) {
    const v = clean();
    const problem = Array.isArray(value) ? [0] : typeof value === "number" ? 1 : "unreadable";
    Object.assign(v.unchecked, { [key]: problem });
    assert.equal(isVerified(v), false, key);
    assert.equal(uncheckedReasons(v).length, 1, key);
  }
});

test("a gap this version has no words for still counts", () => {
  const v = clean();
  Object.assign(v.unchecked, { something_new: 2 });
  assert.equal(isVerified(v), false);
});

test("anything left in the file means not verified", () => {
  for (const left of [
    { leftover: [{ page: 0, sample: "a..." }] },
    { leftover_annotations: [{ page: 0, kind: "link" }] },
    { still_stored: 1 },
  ]) {
    const v = { ...clean(), ...left };
    assert.equal(leftoverCount(v), 1);
    assert.equal(isVerified(v), false);
  }
});

test("names the pages that still show what was removed", () => {
  const v = clean();
  v.unchecked.still_shown = [1, 4];
  assert.match(uncheckedReasons(v)[0], /page 2, 5/);
});
