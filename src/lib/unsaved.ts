// Decisions that protect unsaved work. No Tauri or Vue imports, so tests/ can
// run them in plain Node.

export type CloseChoice = "save" | "discard" | "cancel";

/** The open document, as seen by whoever is about to close it. */
export interface OpenWork {
  name: () => string;
  /** An operation is still running, so saving is not possible right now. */
  busy: () => boolean;
  dirty: () => boolean;
  /** Apply text still being typed on the page. False when that failed. */
  commit: () => Promise<boolean>;
  /** Leaves dirty() true when the save failed or was cancelled. */
  save: () => Promise<void>;
}

export interface CloseQuestions {
  unsaved: (name: string) => Promise<CloseChoice>;
  /** True to close even though an operation is still running. */
  busy: () => Promise<boolean>;
}

/** May the window close now? Only true when nothing is lost, or the user said so. */
export async function mayClose(work: OpenWork, ask: CloseQuestions): Promise<boolean> {
  if (work.busy()) return ask.busy();
  if (!(await work.commit())) return false;
  if (!work.dirty()) return true;
  const choice = await ask.unsaved(work.name());
  if (choice === "save") {
    await work.save();
    return !work.dirty();
  }
  return choice === "discard";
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
