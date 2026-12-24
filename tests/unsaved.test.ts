import assert from "node:assert/strict";
import { test } from "node:test";
import {
  applyDrafts,
  mayClose,
  sameText,
  saveAsking,
  timestampBlocked,
  type CloseChoice,
  type OpenWork,
} from "../src/lib/unsaved.ts";

function work(over: Partial<OpenWork> & { isDirty?: boolean } = {}) {
  const log: string[] = [];
  let dirty = over.isDirty ?? false;
  const doc: OpenWork = {
    name: () => "a.pdf",
    busy: () => false,
    dirty: () => dirty,
    commit: async () => {
      log.push("commit");
      return null;
    },
    save: async () => {
      log.push("save");
      dirty = false;
    },
    ...over,
  };
  return { doc, log, setDirty: (d: boolean) => (dirty = d) };
}

function answers(choice: CloseChoice, whileBusy = false) {
  const asked: string[] = [];
  return {
    asked,
    ask: {
      unsaved: async (name: string) => {
        asked.push(name);
        return choice;
      },
      busy: async () => {
        asked.push("busy");
        return whileBusy;
      },
      failed: async (why: string) => {
        asked.push(why);
      },
    },
  };
}

test("closes without a question when nothing changed", async () => {
  const { doc, log } = work();
  const { ask, asked } = answers("cancel");
  assert.equal(await mayClose(doc, ask), true);
  assert.deepEqual([asked, log], [[], ["commit"]]);
});

test("Save saves, then closes", async () => {
  const { doc, log } = work({ isDirty: true });
  const { ask, asked } = answers("save");
  assert.equal(await mayClose(doc, ask), true);
  assert.deepEqual([asked, log], [["a.pdf"], ["commit", "save"]]);
});

test("stays open when the save failed or was cancelled", async () => {
  const { doc } = work({ isDirty: true, save: async () => {} });
  assert.equal(await mayClose(doc, answers("save").ask), false);
});

test("Don't save closes without saving, Cancel stays open", async () => {
  for (const [choice, closes] of [["discard", true], ["cancel", false]] as const) {
    const { doc, log } = work({ isDirty: true });
    assert.equal(await mayClose(doc, answers(choice).ask), closes);
    assert.deepEqual(log, ["commit"]);
  }
});

test("text still being typed counts as unsaved work", async () => {
  const w = work();
  w.doc.commit = async () => {
    w.setDirty(true);
    return null;
  };
  const { ask, asked } = answers("cancel");
  assert.equal(await mayClose(w.doc, ask), false);
  assert.deepEqual(asked, ["a.pdf"]);
});

test("stays open and says why when typed text could not be applied", async () => {
  const { doc } = work({ commit: async () => "the note did not fit" });
  const { ask, asked } = answers("discard");
  assert.equal(await mayClose(doc, ask), false);
  assert.deepEqual(asked, ["the note did not fit"]);
});

test("text that could not be applied goes back in its box, the rest is kept", async () => {
  const log: string[] = [];
  const draft = (name: string, problem: string | null) => ({
    apply: async () => {
      log.push(`apply ${name}`);
      return problem;
    },
    restore: () => void log.push(`restore ${name}`),
  });
  const why = await applyDrafts([draft("note", "no room"), draft("field", null), draft("line", "no font")]);
  assert.equal(why, "no room\nno font");
  assert.deepEqual(log, ["apply note", "restore note", "apply field", "apply line", "restore line"]);
  assert.equal(await applyDrafts([draft("field", null)]), null);
});

test("ending a signature needs a yes; other errors are passed on", async () => {
  const calls: boolean[] = [];
  const save = async (endSignature: boolean) => {
    calls.push(endSignature);
    if (!endSignature) throw "SIGNATURE_WILL_END";
    return "saved";
  };
  assert.equal(await saveAsking(save, async () => false), null);
  assert.deepEqual(calls, [false]);
  assert.equal(await saveAsking(save, async () => true), "saved");
  assert.deepEqual(calls, [false, false, true]);
  assert.equal(await saveAsking(async () => "saved", async () => assert.fail("asked")), "saved");
  const full = async () => Promise.reject(new Error("disk full"));
  await assert.rejects(saveAsking(full, async () => true), /disk full/);
});

test("asks first while an operation is running, and does not start another", async () => {
  for (const closes of [true, false]) {
    const { doc, log } = work({ isDirty: true, busy: () => true });
    const { ask, asked } = answers("save", closes);
    assert.equal(await mayClose(doc, ask), closes);
    assert.deepEqual([asked, log], [["busy"], []]);
  }
});

test("trusted time is refused while there are unsaved changes", () => {
  assert.equal(timestampBlocked(false), null);
  assert.match(timestampBlocked(true) ?? "", /unsaved changes/);
  // A second signature is refused, so it must not be the advice.
  assert.doesNotMatch(timestampBlocked(true) ?? "", /sign again/);
});

test("a text box left as it was is not an edit", () => {
  assert.equal(sameText("Same words", "Same words"), true);
  assert.equal(sameText("Same words", "Same word"), false);
  // A one-line box cannot show a line break; Chromium drops it on focus.
  assert.equal(sameText("Same words\r\n", "Same words"), true);
});
