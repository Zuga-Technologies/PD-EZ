import assert from "node:assert/strict";
import { test } from "node:test";
import { mayClose, sameText, timestampBlocked, type CloseChoice, type OpenWork } from "../src/lib/unsaved.ts";

function work(over: Partial<OpenWork> & { isDirty?: boolean } = {}) {
  const log: string[] = [];
  let dirty = over.isDirty ?? false;
  const doc: OpenWork = {
    name: () => "a.pdf",
    busy: () => false,
    dirty: () => dirty,
    commit: async () => {
      log.push("commit");
      return true;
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
    return true;
  };
  const { ask, asked } = answers("cancel");
  assert.equal(await mayClose(w.doc, ask), false);
  assert.deepEqual(asked, ["a.pdf"]);
});

test("stays open when the typed text could not be applied", async () => {
  const { doc } = work({ commit: async () => false });
  assert.equal(await mayClose(doc, answers("discard").ask), false);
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
});

test("a text box left as it was is not an edit", () => {
  assert.equal(sameText("Same words", "Same words"), true);
  assert.equal(sameText("Same words", "Same word"), false);
  // A one-line box cannot show a line break; Chromium drops it on focus.
  assert.equal(sameText("Same words\r\n", "Same words"), true);
});
