// Decisions that protect unsaved work. No Tauri or Vue imports, so tests/ can
// run them in plain Node.

export type CloseChoice = "save" | "discard" | "cancel";

/** The open document, as seen by whoever is about to close it. */
export interface OpenWork {
  name: () => string;
  /** An operation is still running, so saving is not possible right now. */
  busy: () => boolean;
  dirty: () => boolean;
  /** Apply text still being typed on the page. Returns why, when that failed. */
  commit: () => Promise<string | null>;
  /** Leaves dirty() true when the save failed or was cancelled. */
  save: () => Promise<void>;
}

export interface CloseQuestions {
  unsaved: (name: string) => Promise<CloseChoice>;
  /** True to close even though an operation is still running. */
  busy: () => Promise<boolean>;
  /** Tell the user why the window stays open. */
  failed: (why: string) => Promise<void>;
}

/** May the window close now? Only true when nothing is lost, or the user said so. */
export async function mayClose(work: OpenWork, ask: CloseQuestions): Promise<boolean> {
  if (work.busy()) return ask.busy();
  const problem = await work.commit();
  if (problem !== null) {
    await ask.failed(problem);
    return false;
  }
  if (!work.dirty()) return true;
  const choice = await ask.unsaved(work.name());
  if (choice === "save") {
    await work.save();
    return !work.dirty();
  }
  return choice === "discard";
}

/** Text in a box that is still open. */
export interface Draft {
  /** Returns why, when the text could not be applied. */
  apply: () => Promise<string | null>;
  /** Put the text back in its box. */
  restore: () => void;
}

/** Apply every open box. Text that could not be applied stays in its box. */
export async function applyDrafts(drafts: Draft[]): Promise<string | null> {
  const problems: string[] = [];
  for (const draft of drafts) {
    const problem = await draft.apply();
    if (problem === null) continue;
    draft.restore();
    problems.push(problem);
  }
  return problems.length ? problems.join("\n") : null;
}

/** Save, but ask first when that ends the file's signature. Null when the answer was no. */
export async function saveAsking<T>(
  save: (endSignature: boolean) => Promise<T>,
  ask: () => Promise<boolean>,
): Promise<T | null> {
  try {
    return await save(false);
  } catch (e) {
    if (!String(e).includes("SIGNATURE_WILL_END")) throw e;
  }
  return (await ask()) ? save(true) : null;
}

/** Why trusted time can't be added now, or null. It works on the signed file on disk. */
export function timestampBlocked(dirty: boolean): string | null {
  return dirty
    ? "This document has unsaved changes. Trusted time is added to the signed file on disk, so they would be lost. Reopen the signed file first. To keep your changes, make them in the unsigned original and sign that."
    : null;
}

/** Did the user leave the text as it was? Line breaks don't fit in a one-line box. */
export function sameText(before: string, after: string): boolean {
  const flat = (s: string) => s.replace(/[\r\n]+/g, "");
  return flat(before) === flat(after);
}
