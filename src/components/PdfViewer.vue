<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import { confirm, open, save } from "@tauri-apps/plugin-dialog";
import { api, type A11yFixes, type A11yReport, type DocInfo, type FieldInfo, type ObjInfo, type PageDiff, type RedactMatch, type RedactVerification, type SearchHit, type Settings, type StoreCert } from "../lib/api";
import { applyDrafts, sameText, saveAsking, timestampBlocked, type OpenWork } from "../lib/unsaved";
import Icon from "./Icon.vue";

interface RenderSlot {
  url: string | null;
  renderedWidth: number; // device px the current bitmap was rendered at
  loading: boolean;
}

const props = defineProps<{ openPath?: string }>();
const emit = defineEmits<{ (e: "switch-kind", path: string): void }>();

const doc = ref<DocInfo | null>(null);
const toolsOpen = ref(true);
const railOpen = ref(true);
const pages = reactive<RenderSlot[]>([]);
const thumbs = reactive<RenderSlot[]>([]);
const selected = ref<Set<number>>(new Set());
const dirty = ref(false);
const busy = ref(false);
const error = ref<string | null>(null);
const status = ref<string | null>(null);
const zoom = ref(1.0);
const needsPassword = ref(false);
const password = ref("");
const pendingPath = ref<string | null>(null);
const dragFrom = ref<number | null>(null);
const dragOver = ref<number | null>(null);

/// `autofocus` is unreliable on dynamically inserted elements in Chromium —
/// focus explicitly when the element mounts (and select text for overwrite).
/// Deferred a frame: focusing during the opening click's pointerdown lets the
/// click's default processing steal focus right back, instantly blur-closing
/// the editor.
const vFocus = {
  mounted(el: HTMLInputElement | HTMLTextAreaElement) {
    requestAnimationFrame(() => {
      el.focus();
      if (el instanceof HTMLInputElement) el.select();
    });
  },
};

const ZOOM_STEPS = [0.5, 0.67, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0];
const POINTS_TO_CSS = 96 / 72;
const THUMB_CSS_WIDTH = 132;

// ---- annotation tools ----

type Tool = "select" | "highlight" | "note" | "ink" | "arrow" | "polyline" | "edit" | "redact";
const tool = ref<Tool>("select");
const HIGHLIGHT_COLOR = { r: 255, g: 220, b: 60, a: 128 };
const INK_COLOR = { r: 43, g: 74, b: 203, a: 255 };
const INK_WIDTH_PT = 2;
const ARROW_WIDTH_PT = 3;
const ARROW_HEAD_PT = 14; // head barb length, PDF points

type Pt = [number, number];

/// An arrow as ink strokes: the shaft plus two barbs at the tip. Works in any
/// space with uniform scale (CSS px or PDF points); `head` is in that space.
function arrowStrokes(a: Pt, b: Pt, head: number): Pt[][] {
  const dx = b[0] - a[0];
  const dy = b[1] - a[1];
  const len = Math.hypot(dx, dy);
  if (len < 1e-6) return [[a, b]];
  const h = Math.min(head, len * 0.6);
  const ang = Math.atan2(dy, dx);
  const barb = (sign: number): Pt => [
    b[0] - h * Math.cos(ang + sign * 0.45),
    b[1] - h * Math.sin(ang + sign * 0.45),
  ];
  return [[a, b], [barb(1), b, barb(-1)]];
}

interface DragState {
  page: number;
  startX: number;
  startY: number;
  x: number;
  y: number;
  points: [number, number][]; // ink trail, CSS px
}
const drag = ref<DragState | null>(null);
/// Polyline in progress: click to add points, Enter or double-click to finish.
const polyDraft = ref<{ page: number; points: Pt[]; x: number; y: number } | null>(null);
const noteDraft = ref<{ page: number; x: number; y: number; text: string } | null>(null);
const undoStack: { page: number; index: number }[] = [];

// ---- redaction ----
// A region marked for removal. Coordinates are display-space PDF points
// (bottom-left origin) — the same space the engine expects.
interface PendingRedaction {
  page: number;
  left: number;
  bottom: number;
  right: number;
  top: number;
}
const pendingRedactions = ref<PendingRedaction[]>([]);
const redactCount = computed(() => pendingRedactions.value.length);

// Post-redaction report: what was deleted plus the engine's proof pass
// (re-extraction under the applied rects + a fresh whole-document sweep).
interface RedactReport {
  removedText: number;
  removedImages: number;
  removedOther: number;
  removedNotes: number;
  removedLinks: number;
  removedFields: number;
  pages: number;
  verify: RedactVerification | null;
  verifyError: string | null;
}
const redactReport = ref<RedactReport | null>(null);
const reportRemovedTotal = computed(() => {
  const r = redactReport.value;
  return r
    ? r.removedText + r.removedImages + r.removedOther + r.removedNotes + r.removedLinks + r.removedFields
    : 0;
});
const reportLeftover = computed(() => {
  const v = redactReport.value?.verify;
  return v ? v.leftover.length + v.leftover_annotations.length : 0;
});
/** Why the proof pass is incomplete, or "" when it looked at everything. */
const reportUnchecked = computed(() => {
  const u = redactReport.value?.verify?.unchecked;
  if (!u) return "";
  const parts: string[] = [];
  if (u.pages.length) {
    const shown = u.pages.slice(0, 20).map((p) => p + 1).join(", ");
    const more = u.pages.length > 20 ? ` and ${u.pages.length - 20} more` : "";
    parts.push(`the text on page ${shown}${more} could not be read`);
  }
  if (u.unplaced_chars) parts.push(`${u.unplaced_chars} character(s) on redacted pages have no position`);
  if (u.unplaced_matches) parts.push(`${u.unplaced_matches} sensitive pattern(s) have no position on the page`);
  if (u.unplaced_objects) parts.push(`${u.unplaced_objects} item(s) on redacted pages have no position`);
  if (u.unplaced_annotations) {
    parts.push(`${u.unplaced_annotations} note(s), link(s) or form field(s) on redacted pages have no position`);
  }
  if (u.descriptions) {
    parts.push(`${u.descriptions} hidden description(s) for screen readers may repeat what was removed`);
  }
  if (u.annotations_error) parts.push(`notes, links and form fields could not be checked (${u.annotations_error})`);
  return parts.join("; ");
});
const redactScanOpen = ref(false);
const scanning = ref(false);
const redactKinds = reactive({ SSN: true, Email: true, Card: true, Phone: false });
const redactMatches = ref<(RedactMatch & { chosen: boolean })[]>([]);

function redactCss(r: PendingRedaction) {
  const scale = POINTS_TO_CSS * zoom.value;
  const pageH = doc.value!.pages[r.page].height;
  return {
    left: r.left * scale + "px",
    top: (pageH - r.top) * scale + "px",
    width: Math.max((r.right - r.left) * scale, 2) + "px",
    height: Math.max((r.top - r.bottom) * scale, 2) + "px",
  };
}

function removePendingRedaction(target: PendingRedaction) {
  pendingRedactions.value = pendingRedactions.value.filter((r) => r !== target);
}

async function scanForPatterns() {
  if (!doc.value || busy.value) return;
  const kinds = Object.entries(redactKinds)
    .filter(([, on]) => on)
    .map(([k]) => k);
  if (!kinds.length) return;
  scanning.value = true;
  error.value = null;
  try {
    const found = await api.findPatterns(doc.value.id, kinds);
    redactMatches.value = found.map((m) => ({ ...m, chosen: true }));
  } catch (e) {
    error.value = String(e);
  } finally {
    scanning.value = false;
  }
}

function addChosenMatches() {
  for (const m of redactMatches.value) {
    if (!m.chosen) continue;
    pendingRedactions.value.push({
      page: m.page,
      left: m.left,
      bottom: m.bottom,
      right: m.right,
      top: m.top,
    });
  }
  redactMatches.value = [];
  redactScanOpen.value = false;
  tool.value = "redact";
  status.value = `${pendingRedactions.value.length} region(s) marked — review, then Apply to remove`;
}

// ---- settings (the network contract) ----
const settingsOpen = ref(false);
const settings = ref<Settings>({
  allow_trusted_timestamp: false,
  tsa_url: "",
});

async function setTsaUrl(url: string) {
  try {
    settings.value = await api.setSettings({ ...settings.value, tsa_url: url });
  } catch (e) {
    error.value = String(e);
  }
}

async function loadSettings() {
  try {
    settings.value = await api.getSettings();
  } catch {
    /* defaults (fully offline) stand */
  }
}

async function toggleSetting(key: keyof Settings) {
  const next = { ...settings.value, [key]: !settings.value[key] };
  try {
    settings.value = await api.setSettings(next);
  } catch (e) {
    error.value = String(e);
  }
}

// ---- signing (PAdES B-B) ----
const signOpen = ref(false);
const signing = ref(false);
const signSource = ref<"store" | "pfx">("pfx");
const storeCerts = ref<StoreCert[]>([]);
const storeThumbprint = ref("");
const signPfxPath = ref("");
const signPassword = ref("");
const signReason = ref("");
const signName = ref("");
const signLocation = ref("");
const signError = ref<string | null>(null);
const addingTimestamp = ref(false);
const timestampError = ref<string | null>(null);

const signPfxName = computed(() => {
  const p = signPfxPath.value;
  const i = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return i >= 0 ? p.slice(i + 1) : p;
});

function certLabel(c: StoreCert): string {
  const badge = c.tpm_backed ? " · TPM" : "";
  const alg = c.rsa ? "" : ` · ${c.algorithm} (not supported yet)`;
  return `${c.subject || "(no name)"} · expires ${c.not_after}${badge}${alg}`;
}

// Opening the Sign panel refreshes the Windows store list; default to the
// store when it has a usable cert (the zero-friction path).
watch(signOpen, (isOpen) => {
  if (!isOpen) return;
  void api.listWindowsCerts().then((certs) => {
    storeCerts.value = certs;
    const usable = certs.filter((c) => c.rsa);
    if (usable.length && !storeThumbprint.value) {
      storeThumbprint.value = usable[0].thumbprint;
      signSource.value = "store";
    }
  }).catch(() => {
    storeCerts.value = [];
  });
});

async function choosePfx() {
  const picked = await open({
    multiple: false,
    filters: [{ name: "Digital ID", extensions: ["pfx", "p12"] }],
  });
  if (typeof picked === "string") signPfxPath.value = picked;
}

async function doSign() {
  if (!doc.value || signing.value) return;
  if (signSource.value === "pfx" && !signPfxPath.value) {
    signError.value = "Choose a .pfx / .p12 digital ID first.";
    return;
  }
  if (signSource.value === "store" && !storeThumbprint.value) {
    signError.value = "Pick a certificate from the Windows store first.";
    return;
  }
  const suggested = doc.value.path.replace(/\.pdf$/i, "") + "-signed.pdf";
  const out = await save({
    defaultPath: suggested,
    filters: [{ name: "PDF", extensions: ["pdf"] }],
  });
  if (!out) return;
  signing.value = true;
  signError.value = null;
  try {
    const info =
      signSource.value === "store"
        ? await api.signDocumentStore(
            doc.value.id,
            storeThumbprint.value,
            signReason.value,
            signName.value,
            signLocation.value,
            out,
          )
        : await api.signDocument(
            doc.value.id,
            signPfxPath.value,
            signPassword.value,
            signReason.value,
            signName.value,
            signLocation.value,
            out,
          );
    applyInfo(info);
    dirty.value = false; // the signed file on disk is now the document
    signOpen.value = false;
    signPassword.value = "";
    status.value = "Signed. The document is saved and cryptographically sealed.";
  } catch (e) {
    signError.value = String(e);
  } finally {
    signing.value = false;
  }
}

async function doAddTrustedTimestamp() {
  if (!doc.value || addingTimestamp.value) return;
  timestampError.value = timestampBlocked(dirty.value);
  if (timestampError.value) return;
  addingTimestamp.value = true;
  try {
    applyInfo(await api.addTrustedTimestamp(doc.value.id));
    status.value = "Trusted timestamp added — the signature now proves when it was made.";
  } catch (e) {
    timestampError.value = String(e);
  } finally {
    addingTimestamp.value = false;
  }
}

async function applyRedactions() {
  if (!doc.value || busy.value || !pendingRedactions.value.length) return;
  const n = pendingRedactions.value.length;
  const ok = await confirm(
    `Permanently remove the content under ${n} marked region(s)? This deletes the underlying text and images, and any notes, links and form fields the regions touch. It cannot be undone.`,
    { title: "Apply redactions", kind: "warning" },
  );
  if (!ok) return;
  busy.value = true;
  error.value = null;
  try {
    const regions = [...pendingRedactions.value];
    const byPage = new Map<number, PendingRedaction[]>();
    for (const r of regions) {
      const list = byPage.get(r.page) ?? [];
      list.push(r);
      byPage.set(r.page, list);
    }
    let removedText = 0;
    let removedImages = 0;
    let removedOther = 0;
    let removedNotes = 0;
    let removedLinks = 0;
    let removedFields = 0;
    for (const [page, rects] of byPage) {
      const out = await api.redactRegions(
        doc.value.id,
        page,
        rects.map((r) => ({ left: r.left, bottom: r.bottom, right: r.right, top: r.top })),
      );
      removedText += out.removed_text;
      removedImages += out.removed_images;
      removedOther += out.removed_other;
      removedNotes += out.removed_notes;
      removedLinks += out.removed_links;
      removedFields += out.removed_fields;
      dirty.value = true; // even if a later page fails
      pendingRedactions.value = pendingRedactions.value.filter((r) => r.page !== page);
    }
    applyInfo(doc.value); // fields, objects and undo steps point at things now gone

    // Proof pass: re-check the exact regions just applied, and re-sweep the
    // whole document for every pattern kind (broader than what was scanned —
    // anything still present belongs in the report). A verify failure must not
    // swallow the redaction result, so it is caught separately.
    let verify: RedactVerification | null = null;
    let verifyError: string | null = null;
    try {
      verify = await api.verifyRedactions(doc.value.id, regions, ["SSN", "Email", "Card", "Phone"]);
    } catch (e) {
      verifyError = String(e);
    }
    redactReport.value = {
      removedText,
      removedImages,
      removedOther,
      removedNotes,
      removedLinks,
      removedFields,
      pages: byPage.size,
      verify,
      verifyError,
    };
    status.value = `Content removed from ${byPage.size} page(s). Save to keep it.`;
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

// ---- watermark / header-footer (stamp) ----
const stampOpen = ref(false);
const wmText = ref("CONFIDENTIAL");
const wmSize = ref(64);
const wmOpacity = ref(30);
const wmDiagonal = ref(true);
const hfTop = ref(false);
const hfAlign = ref(1);
const hfTemplate = ref("Page {page} of {pages}");

async function applyWatermark() {
  if (!doc.value) return;
  try {
    applyInfo(await api.addWatermark(doc.value.id, wmText.value, wmSize.value, wmOpacity.value, wmDiagonal.value));
    dirty.value = true;
    stampOpen.value = false;
    status.value = "Watermark applied to every page — Save to keep it";
  } catch (e) {
    error.value = String(e);
  }
}

async function applyHeaderFooter() {
  if (!doc.value) return;
  try {
    applyInfo(await api.addHeaderFooter(doc.value.id, hfTop.value, hfAlign.value, hfTemplate.value));
    dirty.value = true;
    stampOpen.value = false;
    status.value = `${hfTop.value ? "Header" : "Footer"} applied — Save to keep it`;
  } catch (e) {
    error.value = String(e);
  }
}

// ---- edit text & images ----
const objectsByPage = ref<Map<number, ObjInfo[]>>(new Map());
const objEditor = ref<{
  page: number;
  index: number;
  value: string;
  fontPx: number;
  css: { left: string; top: string; width: string; height: string };
} | null>(null);
const selectedObj = ref<{
  page: number;
  index: number;
  kind: string;
  css: { left: string; top: string; width: string; height: string };
} | null>(null);

async function loadObjects(index: number, force = false) {
  if (!doc.value || tool.value !== "edit") return;
  if (!force && objectsByPage.value.has(index)) return;
  try {
    const objects = await api.listPageObjects(doc.value.id, index);
    const next = new Map(objectsByPage.value);
    next.set(index, objects);
    objectsByPage.value = next;
  } catch {
    /* page shows without edit outlines */
  }
}

function objCss(o: ObjInfo) {
  const scale = POINTS_TO_CSS * zoom.value;
  const pageH = doc.value!.pages[o.page].height;
  return {
    left: o.left * scale + "px",
    top: (pageH - o.top) * scale + "px",
    width: Math.max((o.right - o.left) * scale, 4) + "px",
    height: Math.max((o.top - o.bottom) * scale, 4) + "px",
  };
}

function handleEditClick(index: number, px: number, py: number): void {
  const objects = objectsByPage.value.get(index) ?? [];
  const hit = objects
    .filter((o) => px >= o.left && px <= o.right && py >= o.bottom && py <= o.top)
    .sort((a, b) => (a.right - a.left) * (a.top - a.bottom) - (b.right - b.left) * (b.top - b.bottom))[0];
  if (!hit) {
    objEditor.value = null;
    selectedObj.value = null;
    return;
  }
  if (hit.kind === "Text") {
    selectedObj.value = null;
    objEditor.value = {
      page: index,
      index: hit.index,
      value: hit.text,
      fontPx: hit.font_size * POINTS_TO_CSS * zoom.value,
      css: objCss(hit),
    };
  } else {
    objEditor.value = null;
    selectedObj.value = { page: index, index: hit.index, kind: hit.kind, css: objCss(hit) };
  }
}

/** Returns why, when the edit could not be applied. */
async function submitObjEditor(): Promise<string | null> {
  const ed = objEditor.value;
  objEditor.value = null;
  if (!ed || !doc.value) return null;
  const before = objectsByPage.value.get(ed.page)?.find((o) => o.index === ed.index);
  if (before && sameText(before.text, ed.value)) return null;
  try {
    const objects = await api.setTextObject(doc.value.id, ed.page, ed.index, ed.value);
    const next = new Map(objectsByPage.value);
    next.set(ed.page, objects);
    objectsByPage.value = next;
    dirty.value = true;
  } catch (e) {
    return (error.value = String(e));
  }
  await refreshPage(ed.page);
  return null;
}

function onObjEditorBlur(event: FocusEvent) {
  const oid = (event.target as HTMLElement).dataset.oid;
  const ed = objEditor.value;
  if (ed && oid === `${ed.page}:${ed.index}`) void submitObjEditor();
}

async function deleteSelectedObj() {
  const sel = selectedObj.value;
  selectedObj.value = null;
  if (!sel || !doc.value) return;
  try {
    const objects = await api.deletePageObject(doc.value.id, sel.page, sel.index);
    const next = new Map(objectsByPage.value);
    next.set(sel.page, objects);
    objectsByPage.value = next;
    dirty.value = true;
    await refreshPage(sel.page);
  } catch (e) {
    error.value = String(e);
  }
}

watch(tool, (t) => {
  polyDraft.value = null;
  if (t === "edit") {
    for (const index of visiblePages) void loadObjects(index);
  } else {
    objEditor.value = null;
    selectedObj.value = null;
  }
});

// ---- OCR ----
const ocrOpen = ref(false);

async function runOcr() {
  if (!doc.value || busy.value) return;
  ocrOpen.value = false;
  busy.value = true;
  error.value = null;
  status.value = `Recognizing ${doc.value.page_count} ${doc.value.page_count === 1 ? "page" : "pages"}… (about a second per page)`;
  try {
    applyInfo(await api.ocrDocument(doc.value.id, 300));
    dirty.value = true;
    status.value = "Text recognized — try Ctrl+F, then Save to keep it";
  } catch (e) {
    status.value = null;
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

// ---- export & create ----
const exportOpen = ref(false);
const exportFormat = ref<"png" | "jpeg" | "txt">("png");
const exportDpi = ref(150);

async function runExport() {
  if (!doc.value) return;
  error.value = null;
  try {
    if (exportFormat.value === "txt") {
      const target = await save({
        title: "Export text",
        defaultPath: title.value.replace(/\.pdf$/i, ".txt"),
        filters: [{ name: "Text", extensions: ["txt"] }],
      });
      if (!target) return;
      const pages = await api.exportText(doc.value.id, target);
      status.value = `Text from ${pages} pages exported`;
    } else {
      const dir = await open({ title: "Export pages into folder", directory: true });
      if (typeof dir !== "string") return;
      busy.value = true;
      const pages = await api.exportPages(
        doc.value.id,
        dir,
        exportFormat.value === "jpeg",
        exportDpi.value,
      );
      status.value = `${pages} pages exported as ${exportFormat.value.toUpperCase()} (${exportDpi.value} DPI)`;
    }
    exportOpen.value = false;
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function createFromImages() {
  error.value = null;
  const picked = await open({
    title: "Choose images (one page each)",
    filters: [{ name: "Images", extensions: ["png", "jpg", "jpeg", "bmp", "webp", "tiff"] }],
    multiple: true,
  });
  const paths = Array.isArray(picked) ? picked : typeof picked === "string" ? [picked] : [];
  if (!paths.length) return;
  const out = await save({
    title: "Save new PDF as",
    defaultPath: "images.pdf",
    filters: [{ name: "PDF documents", extensions: ["pdf"] }],
  });
  if (!out) return;
  if (!(await confirmDiscard())) return;
  busy.value = true;
  try {
    await api.imagesToPdf(paths, out);
    await loadDocument(out);
    status.value = `Created ${title.value} from ${paths.length} image${paths.length > 1 ? "s" : ""}`;
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

// ---- protect (password) ----
const protectOpen = ref(false);
const protectPw = ref("");
const protectPw2 = ref("");
const protectError = ref<string | null>(null);

async function applyProtect() {
  if (!doc.value) return;
  protectError.value = null;
  if (protectPw.value.length < 4) {
    protectError.value = "Password must be at least 4 characters.";
    return;
  }
  if (protectPw.value !== protectPw2.value) {
    protectError.value = "Passwords don't match.";
    return;
  }
  try {
    doc.value = await api.setDocumentPassword(doc.value.id, protectPw.value);
    dirty.value = true;
    protectOpen.value = false;
    protectPw.value = protectPw2.value = "";
    status.value = "Password set — Save to encrypt the file (AES-256)";
  } catch (e) {
    protectError.value = String(e);
  }
}

async function removeProtect() {
  if (!doc.value) return;
  try {
    doc.value = await api.setDocumentPassword(doc.value.id, null);
    dirty.value = true;
    protectOpen.value = false;
    status.value = "Password removed — Save to write the unencrypted file";
  } catch (e) {
    protectError.value = String(e);
  }
}

// ---- form fill ----
const fieldsByPage = ref<Map<number, FieldInfo[]>>(new Map());
const fieldEditor = ref<{
  page: number;
  index: number;
  value: string;
  css: { left: string; top: string; width: string; height: string };
} | null>(null);

async function loadFields(index: number) {
  if (!doc.value || fieldsByPage.value.has(index)) return;
  try {
    const fields = await api.listFormFields(doc.value.id, index);
    if (fields.length) {
      const next = new Map(fieldsByPage.value);
      next.set(index, fields);
      fieldsByPage.value = next;
    } else {
      fieldsByPage.value.set(index, []);
    }
  } catch {
    /* non-fatal; page just shows without field tints */
  }
}

function fieldCss(f: FieldInfo) {
  const scale = POINTS_TO_CSS * zoom.value;
  const pageH = doc.value!.pages[f.page].height;
  return {
    left: f.left * scale + "px",
    top: (pageH - f.top) * scale + "px",
    width: Math.max((f.right - f.left) * scale, 4) + "px",
    height: Math.max((f.top - f.bottom) * scale, 4) + "px",
  };
}

/** Returns why, when the value could not be set. */
async function applyFieldValue(page: number, index: number, value: string): Promise<string | null> {
  if (!doc.value) return null;
  const before = fieldsByPage.value.get(page)?.find((f) => f.index === index);
  if (before?.kind === "Text" && sameText(before.value, value)) return null;
  try {
    const fields = await api.setFormField(doc.value.id, page, index, value);
    const next = new Map(fieldsByPage.value);
    next.set(page, fields);
    fieldsByPage.value = next;
    dirty.value = true;
  } catch (e) {
    return (error.value = String(e));
  }
  await refreshPage(page);
  return null;
}

async function submitFieldEditor(): Promise<string | null> {
  const ed = fieldEditor.value;
  fieldEditor.value = null;
  return ed ? applyFieldValue(ed.page, ed.index, ed.value) : null;
}

function onEditorBlur(event: FocusEvent) {
  // Only commit if this input still IS the active editor — Tab/Enter moves
  // replace the editor before the old input blurs.
  const fid = (event.target as HTMLElement).dataset.fid;
  const ed = fieldEditor.value;
  if (ed && fid === `${ed.page}:${ed.index}`) void submitFieldEditor();
}

/// Reading-order text fields on a page (top-to-bottom, then left-to-right).
function textFieldsInOrder(page: number): FieldInfo[] {
  return (fieldsByPage.value.get(page) ?? [])
    .filter((f) => f.kind === "Text")
    .sort((a, b) => b.top - a.top || a.left - b.left);
}

/// Commit the current editor and move to the next/previous text field.
function moveEditor(delta: number) {
  const ed = fieldEditor.value;
  if (!ed) return;
  const ordered = textFieldsInOrder(ed.page);
  const pos = ordered.findIndex((f) => f.index === ed.index);
  const next = ordered[(pos + delta + ordered.length) % ordered.length];
  void applyFieldValue(ed.page, ed.index, ed.value);
  fieldEditor.value =
    next && next.index !== ed.index
      ? { page: ed.page, index: next.index, value: next.value, css: fieldCss(next) }
      : null;
}

/// Returns true if the click landed on a form field and was handled.
function handleFieldClick(index: number, px: number, py: number, cssX: number, cssY: number): boolean {
  const fields = fieldsByPage.value.get(index) ?? [];
  const hit = fields.find(
    (f) => px >= f.left && px <= f.right && py >= f.bottom && py <= f.top,
  );
  if (!hit) return false;
  if (hit.kind === "Text") {
    void cssX;
    void cssY;
    fieldEditor.value = {
      page: index,
      index: hit.index,
      value: hit.value,
      css: fieldCss(hit),
    };
  } else if (hit.kind === "Checkbox") {
    void applyFieldValue(index, hit.index, hit.checked ? "false" : "true");
  } else if (hit.kind === "RadioButton") {
    void applyFieldValue(index, hit.index, "true");
  } else {
    return false; // combo/list not editable yet — fall through
  }
  return true;
}

// ---- text search ----
const searchQuery = ref("");
const searchHits = ref<SearchHit[]>([]);
const searchCurrent = ref(0); // current hit number
const searchTotal = computed(() =>
  searchHits.value.length ? Math.max(...searchHits.value.map((h) => h.hit)) + 1 : 0,
);
const searchInput = ref<HTMLInputElement | null>(null);

/// Committed marks kept on screen until the engine re-render lands, so the
/// page never shows a gap between preview and painted annotation.
interface PendingMark {
  key: number;
  page: number;
  rect?: { left: number; top: number; width: number; height: number };
  points?: [number, number][];
  strokes?: [number, number][][];
}
const pendingMarks = ref<PendingMark[]>([]);
let pendingKey = 0;

/// Markup kinds the user may delete — never Link/Widget (form fields).
const DELETABLE_KINDS = new Set([
  "Highlight", "Text", "Ink", "Square", "Circle", "FreeText",
  "Underline", "StrikeOut", "Squiggly", "Stamp",
]);
const selectedAnnot = ref<{
  page: number;
  index: number;
  kind: string;
  css: { left: number; top: number; width: number; height: number };
} | null>(null);

const title = computed(() => {
  // Filename, always — PDF metadata titles are junk too often ("(anonymous)",
  // "Microsoft Word - final_v2.docx") to put in the toolbar.
  const p = doc.value?.path ?? "";
  return p.split(/[\\/]/).pop() ?? "";
});

function cssWidth(index: number): number {
  const dims = doc.value!.pages[index];
  return Math.round(dims.width * POINTS_TO_CSS * zoom.value);
}
function cssHeight(index: number): number {
  const dims = doc.value!.pages[index];
  return Math.round(dims.height * POINTS_TO_CSS * zoom.value);
}
function thumbHeight(index: number): number {
  const dims = doc.value!.pages[index];
  return Math.round((THUMB_CSS_WIDTH * dims.height) / dims.width);
}
function dpr(): number {
  return window.devicePixelRatio || 1;
}

// ---- lazy rendering (shared by main pages and thumbnails) ----

const scroller = ref<HTMLElement | null>(null);
const rail = ref<HTMLElement | null>(null);
const visiblePages = new Set<number>();
const visibleThumbs = new Set<number>();
let pageObserver: IntersectionObserver | null = null;
let thumbObserver: IntersectionObserver | null = null;

const pageEls = new Map<number, HTMLElement>();
function observePage(el: Element | null, index: number) {
  if (!el) {
    pageEls.delete(index);
    return;
  }
  pageEls.set(index, el as HTMLElement);
  if (!pageObserver) return;
  (el as HTMLElement).dataset.page = String(index);
  pageObserver.observe(el);
}
function scrollToPage(index: number) {
  pageEls.get(index)?.scrollIntoView({ behavior: "smooth", block: "start" });
}
function observeThumb(el: Element | null, index: number) {
  if (!el || !thumbObserver) return;
  (el as HTMLElement).dataset.page = String(index);
  thumbObserver.observe(el);
}

function makeObserver(
  root: HTMLElement | null,
  visible: Set<number>,
  render: (index: number) => void,
  onExit?: (index: number) => void,
): IntersectionObserver {
  return new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        const index = Number((entry.target as HTMLElement).dataset.page);
        if (entry.isIntersecting) {
          visible.add(index);
          render(index);
        } else {
          visible.delete(index);
          onExit?.(index);
        }
      }
    },
    { root, rootMargin: "600px 0px" },
  );
}

async function renderSlot(slots: RenderSlot[], index: number, want: number, jpeg: boolean) {
  if (!doc.value) return;
  const slot = slots[index];
  if (!slot || slot.loading || (slot.url && slot.renderedWidth === want)) return;
  slot.loading = true;
  try {
    const rendered = await api.renderPage(doc.value.id, index, want, jpeg);
    // Pre-decode before swapping src: assigning a big data-URL directly
    // blanks the <img> for the decode duration (the "blink").
    const pre = new Image();
    pre.src = rendered.data_url;
    await pre.decode().catch(() => {});
    slot.url = rendered.data_url;
    slot.renderedWidth = want;
  } catch (e) {
    error.value = String(e);
  } finally {
    slot.loading = false;
  }
}

function renderPageIfStale(index: number) {
  void loadFields(index);
  void loadObjects(index);
  const want = Math.round(cssWidth(index) * dpr());
  const slot = pages[index];
  if (slot && (!slot.url || slot.renderedWidth !== want)) {
    void renderSlot(pages, index, want, true).then(() => {
      // Zoom may have moved again while this render was in flight.
      const now = Math.round(cssWidth(index) * dpr());
      if (visiblePages.has(index) && pages[index] && pages[index].renderedWidth !== now) {
        renderPageIfStale(index);
      }
    });
  }
}
function renderThumbIfStale(index: number) {
  void renderSlot(thumbs, index, Math.round(THUMB_CSS_WIDTH * dpr()), false);
}
// Full-page bitmaps are big; drop them once a page scrolls far off-screen so
// a long document can't accumulate hundreds of MB inside the webview.
function evictPage(index: number) {
  const slot = pages[index];
  if (slot && !slot.loading) {
    slot.url = null;
    slot.renderedWidth = 0;
  }
}

watch(zoom, () => {
  for (const index of visiblePages) renderPageIfStale(index);
});

// ---- document lifecycle ----

function applyInfo(info: DocInfo) {
  doc.value = info;
  pages.length = 0;
  thumbs.length = 0;
  for (let i = 0; i < info.page_count; i++) {
    pages.push({ url: null, renderedWidth: 0, loading: false });
    thumbs.push({ url: null, renderedWidth: 0, loading: false });
  }
  selected.value = new Set();
  selectedAnnot.value = null;
  fieldEditor.value = null;
  fieldsByPage.value = new Map();
  objEditor.value = null;
  selectedObj.value = null;
  objectsByPage.value = new Map();
  undoStack.length = 0; // annotation indices are stale after any page op
  // Already-visible elements get no new intersection event; refresh them.
  for (const index of visiblePages) renderPageIfStale(index);
  for (const index of visibleThumbs) renderThumbIfStale(index);
}

async function confirmDiscard(): Promise<boolean> {
  if (!dirty.value) return true;
  return confirm("You have unsaved changes. Discard them?", {
    title: "PD-EZ",
    kind: "warning",
  });
}

async function openFile() {
  if (!(await confirmDiscard())) return;
  const path = await open({
    title: "Open document",
    filters: [{ name: "Documents", extensions: ["pdf", "md", "markdown"] }],
    multiple: false,
  });
  if (typeof path !== "string") return;
  if (/\.(md|markdown)$/i.test(path)) {
    emit("switch-kind", path);
    return;
  }
  await loadDocument(path);
}

async function loadDocument(path: string, pw?: string) {
  error.value = null;
  status.value = null;
  needsPassword.value = false;
  try {
    if (doc.value) {
      const old = doc.value.id;
      doc.value = null;
      void api.closeDocument(old);
    }
    const info = await api.openDocument(path, pw);
    dirty.value = false;
    searchQuery.value = "";
    searchHits.value = [];
    applyInfo(info);
  } catch (e) {
    if (String(e).includes("PASSWORD_REQUIRED")) {
      pendingPath.value = path;
      needsPassword.value = true;
      if (pw) error.value = "Wrong password — try again.";
    } else {
      error.value = String(e);
    }
  }
}

function submitPassword() {
  if (pendingPath.value) void loadDocument(pendingPath.value, password.value);
}

// ---- organize operations ----

const selectionList = computed(() => [...selected.value].sort((a, b) => a - b));

function toggleSelect(index: number, event: MouseEvent) {
  const next = new Set(selected.value);
  if (event.ctrlKey || event.metaKey) {
    next.has(index) ? next.delete(index) : next.add(index);
  } else {
    next.clear();
    next.add(index);
    // Plain click = navigation too: bring that page into view.
    scrollToPage(index);
  }
  selected.value = next;
}

async function mutate(op: () => Promise<DocInfo>) {
  if (!doc.value || busy.value) return;
  busy.value = true;
  error.value = null;
  status.value = null;
  try {
    const info = await op();
    applyInfo(info);
    dirty.value = true;
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

function rotateSelection(quarterTurns: number) {
  const indices = selectionList.value;
  if (!indices.length) return;
  const keep = new Set(indices);
  void mutate(() => api.rotatePages(doc.value!.id, indices, quarterTurns)).then(() => {
    selected.value = keep; // rotation doesn't change indices
  });
}

async function deleteSelection() {
  const indices = selectionList.value;
  if (!indices.length || !doc.value) return;
  const noun = indices.length === 1 ? `page ${indices[0] + 1}` : `${indices.length} pages`;
  if (!(await confirm(`Delete ${noun}?`, { title: "PD-EZ", kind: "warning" }))) return;
  void mutate(() => api.deletePages(doc.value!.id, indices));
}

function onDrop(dest: number) {
  const from = dragFrom.value;
  dragFrom.value = null;
  dragOver.value = null;
  if (from === null || !doc.value || from === dest) return;
  const order = [...Array(doc.value.page_count).keys()];
  order.splice(from, 1);
  order.splice(dest, 0, from);
  void mutate(() => api.reorderPages(doc.value!.id, order));
}

// ---- annotation interactions ----

function cssToPdf(index: number, cssX: number, cssY: number): [number, number] {
  const scale = POINTS_TO_CSS * zoom.value;
  const dims = doc.value!.pages[index];
  return [cssX / scale, dims.height - cssY / scale];
}

function pagePoint(event: PointerEvent): [number, number] {
  const el = (event.currentTarget as HTMLElement).getBoundingClientRect();
  return [
    Math.min(Math.max(event.clientX - el.left, 0), el.width),
    Math.min(Math.max(event.clientY - el.top, 0), el.height),
  ];
}

function onPagePointerDown(event: PointerEvent, index: number) {
  if (!doc.value || busy.value) return;
  if (tool.value === "select") {
    // Keep the page from taking focus — it would blur an opening field editor.
    event.preventDefault();
    void selectAnnotAt(event, index);
    return;
  }
  if (tool.value === "edit") {
    event.preventDefault();
    const [cssX, cssY] = pagePoint(event);
    const [px, py] = cssToPdf(index, cssX, cssY);
    handleEditClick(index, px, py);
    return;
  }
  event.preventDefault();
  const [x, y] = pagePoint(event);
  if (tool.value === "note") {
    noteDraft.value = { page: index, x, y, text: "" };
    return;
  }
  if (tool.value === "polyline") {
    const d = polyDraft.value;
    if (d && d.page === index) d.points.push([x, y]);
    else polyDraft.value = { page: index, points: [[x, y]], x, y };
    return;
  }
  (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
  drag.value = { page: index, startX: x, startY: y, x, y, points: [[x, y]] };
}

function onPagePointerMove(event: PointerEvent, index: number) {
  if (polyDraft.value && polyDraft.value.page === index) {
    const [px, py] = pagePoint(event);
    polyDraft.value.x = px;
    polyDraft.value.y = py;
    return;
  }
  if (!drag.value || drag.value.page !== index) return;
  const [x, y] = pagePoint(event);
  drag.value.x = x;
  drag.value.y = y;
  if (tool.value === "ink") drag.value.points.push([x, y]);
}

async function finishPolyline() {
  const d = polyDraft.value;
  polyDraft.value = null;
  if (!d || !doc.value) return;
  // A double-click lands two pointerdowns on the same spot; collapse repeats.
  const pts = d.points.filter(
    (p, i) => i === 0 || Math.hypot(p[0] - d.points[i - 1][0], p[1] - d.points[i - 1][1]) > 2,
  );
  if (pts.length < 2) return;
  const stroke = pts.map(([x, y]) => cssToPdf(d.page, x, y));
  const mark: PendingMark = { key: pendingKey++, page: d.page, points: pts };
  await addAnnotation(d.page, mark, (id) =>
    api.addInk(id, d.page, [stroke], INK_COLOR, INK_WIDTH_PT),
  );
}

async function onPagePointerUp(index: number) {
  const d = drag.value;
  drag.value = null;
  if (!d || d.page !== index || !doc.value) return;

  if (tool.value === "highlight") {
    const [x0, y0] = cssToPdf(index, Math.min(d.startX, d.x), Math.max(d.startY, d.y));
    const [x1, y1] = cssToPdf(index, Math.max(d.startX, d.x), Math.min(d.startY, d.y));
    if (Math.abs(x1 - x0) < 2 || Math.abs(y1 - y0) < 2) return; // accidental click
    const mark: PendingMark = {
      key: pendingKey++,
      page: index,
      rect: {
        left: Math.min(d.startX, d.x),
        top: Math.min(d.startY, d.y),
        width: Math.abs(d.x - d.startX),
        height: Math.abs(d.y - d.startY),
      },
    };
    await addAnnotation(index, mark, (id) =>
      api.addHighlight(id, index, { left: x0, bottom: y0, right: x1, top: y1 }, HIGHLIGHT_COLOR),
    );
  } else if (tool.value === "ink") {
    if (d.points.length < 2) return;
    const stroke = d.points.map(([x, y]) => cssToPdf(index, x, y));
    const mark: PendingMark = { key: pendingKey++, page: index, points: d.points };
    await addAnnotation(index, mark, (id) =>
      api.addInk(id, index, [stroke], INK_COLOR, INK_WIDTH_PT),
    );
  } else if (tool.value === "arrow") {
    if (Math.hypot(d.x - d.startX, d.y - d.startY) < 6) return; // accidental click
    const strokes = arrowStrokes(
      [d.startX, d.startY],
      [d.x, d.y],
      ARROW_HEAD_PT * POINTS_TO_CSS * zoom.value,
    );
    const pdfStrokes = strokes.map((st) => st.map(([x, y]) => cssToPdf(index, x, y)));
    const mark: PendingMark = { key: pendingKey++, page: index, strokes };
    await addAnnotation(index, mark, (id) =>
      api.addInk(id, index, pdfStrokes, INK_COLOR, ARROW_WIDTH_PT),
    );
  } else if (tool.value === "redact") {
    const [x0, y0] = cssToPdf(index, Math.min(d.startX, d.x), Math.max(d.startY, d.y));
    const [x1, y1] = cssToPdf(index, Math.max(d.startX, d.x), Math.min(d.startY, d.y));
    if (Math.abs(x1 - x0) < 2 || Math.abs(y1 - y0) < 2) return; // accidental click
    pendingRedactions.value.push({ page: index, left: x0, bottom: y0, right: x1, top: y1 });
  }
}

async function selectAnnotAt(event: PointerEvent, index: number) {
  if (!doc.value) return;
  const [cssX, cssY] = pagePoint(event);
  const [px, py] = cssToPdf(index, cssX, cssY);
  // Form fields take priority over annotation selection.
  if (handleFieldClick(index, px, py, cssX, cssY)) {
    selectedAnnot.value = null;
    return;
  }
  try {
    const annots = await api.listAnnotations(doc.value.id, index);
    const scale = POINTS_TO_CSS * zoom.value;
    const pageH = doc.value.pages[index].height;
    const PAD = 3; // points — makes thin ink strokes clickable
    // Smallest containing annotation wins, so a note inside a highlight is
    // still selectable.
    const hit = annots
      .filter((a) => DELETABLE_KINDS.has(a.kind))
      .filter(
        (a) =>
          px >= a.left - PAD && px <= a.right + PAD && py >= a.bottom - PAD && py <= a.top + PAD,
      )
      .sort((a, b) => (a.right - a.left) * (a.top - a.bottom) - (b.right - b.left) * (b.top - b.bottom))[0];
    selectedAnnot.value = hit
      ? {
          page: index,
          index: hit.index,
          kind: hit.kind,
          css: {
            left: hit.left * scale,
            top: (pageH - hit.top) * scale,
            width: (hit.right - hit.left) * scale,
            height: (hit.top - hit.bottom) * scale,
          },
        }
      : null;
  } catch (e) {
    error.value = String(e);
  }
}

async function deleteSelectedAnnot() {
  const sel = selectedAnnot.value;
  selectedAnnot.value = null;
  if (!sel || !doc.value) return;
  try {
    await api.deleteAnnotation(doc.value.id, sel.page, sel.index);
    // Undo entries at higher indices on this page shift down by one.
    for (let i = undoStack.length - 1; i >= 0; i--) {
      const u = undoStack[i];
      if (u.page !== sel.page) continue;
      if (u.index === sel.index) undoStack.splice(i, 1);
      else if (u.index > sel.index) u.index--;
    }
    dirty.value = true;
    await refreshPage(sel.page);
  } catch (e) {
    error.value = String(e);
  }
}

/** Returns why, when the note could not be added; its box then stays open. */
async function submitNote(): Promise<string | null> {
  const draft = noteDraft.value;
  noteDraft.value = null;
  if (!draft || !draft.text.trim() || !doc.value) return null;
  const [x, y] = cssToPdf(draft.page, draft.x, draft.y);
  const problem = await addAnnotation(draft.page, null, (id) =>
    api.addNote(id, draft.page, x, y, draft.text.trim()),
  );
  if (problem !== null) noteDraft.value ??= draft;
  return problem;
}

/** Returns why, when the mark could not be added. */
async function addAnnotation(
  index: number,
  mark: PendingMark | null,
  op: (docId: number) => Promise<import("../lib/api").AnnotInfo[]>,
): Promise<string | null> {
  if (!doc.value) return null;
  if (mark) pendingMarks.value.push(mark);
  try {
    const annots = await op(doc.value.id);
    if (annots.length) undoStack.push({ page: index, index: annots.length - 1 });
    dirty.value = true;
    await refreshPage(index);
    return null;
  } catch (e) {
    return (error.value = String(e));
  } finally {
    if (mark) pendingMarks.value = pendingMarks.value.filter((m) => m.key !== mark.key);
  }
}

async function undoAnnotation() {
  const last = undoStack.pop();
  if (!last || !doc.value) return;
  try {
    await api.deleteAnnotation(doc.value.id, last.page, last.index);
    dirty.value = true;
    await refreshPage(last.page);
  } catch (e) {
    error.value = String(e);
  }
}

/// Re-render a page after a content change WITHOUT dropping the current
/// bitmap — the old image stays up until the new one swaps in (no blink).
async function refreshPage(index: number) {
  const thumb = thumbs[index];
  if (thumb) thumb.renderedWidth = 0;
  if (visibleThumbs.has(index)) renderThumbIfStale(index);

  const page = pages[index];
  if (page) page.renderedWidth = 0;
  if (visiblePages.has(index)) {
    await renderSlot(pages, index, Math.round(cssWidth(index) * dpr()), true);
  }
}

// ---- save ----

async function runSearch() {
  if (!doc.value) return;
  const q = searchQuery.value.trim();
  if (!q) {
    searchHits.value = [];
    return;
  }
  try {
    searchHits.value = await api.searchDocument(doc.value.id, q, false);
    searchCurrent.value = 0;
    if (searchHits.value.length) scrollToHit(0);
  } catch (e) {
    error.value = String(e);
  }
}

function stepSearch(delta: number) {
  if (!searchTotal.value) return;
  searchCurrent.value = (searchCurrent.value + delta + searchTotal.value) % searchTotal.value;
  scrollToHit(searchCurrent.value);
}

function scrollToHit(hit: number) {
  const first = searchHits.value.find((h) => h.hit === hit);
  if (!first || !doc.value || !scroller.value) return;
  const pageEl = scroller.value.querySelector<HTMLElement>(`[data-page="${first.page}"]`);
  if (!pageEl) return;
  const pageH = doc.value.pages[first.page].height;
  const ratio = (pageH - first.top) / pageH;
  scroller.value.scrollTo({
    top: pageEl.offsetTop + pageEl.offsetHeight * ratio - scroller.value.clientHeight / 3,
    behavior: "smooth",
  });
}

function hitCss(h: SearchHit) {
  const scale = POINTS_TO_CSS * zoom.value;
  const pageH = doc.value!.pages[h.page].height;
  return {
    left: h.left * scale + "px",
    top: (pageH - h.top) * scale + "px",
    width: Math.max((h.right - h.left) * scale, 2) + "px",
    height: Math.max((h.top - h.bottom) * scale, 2) + "px",
  };
}

function fmtBytes(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(0)} KB`;
  return `${n} B`;
}

async function compressDoc() {
  if (!doc.value || busy.value) return;
  busy.value = true;
  error.value = null;
  status.value = "Compressing…";
  try {
    const result = await api.compressDocument(doc.value.id);
    applyInfo(result.info);
    dirty.value = true;
    const saved = result.bytes_before - result.bytes_after;
    const pct = result.bytes_before ? Math.round((saved / result.bytes_before) * 100) : 0;
    status.value =
      saved > 0
        ? `${fmtBytes(result.bytes_before)} → ${fmtBytes(result.bytes_after)} (−${pct}%) — Save to keep it`
        : `Already tight: ${fmtBytes(result.bytes_before)} → ${fmtBytes(result.bytes_after)}`;
  } catch (e) {
    status.value = null;
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

// ---- print ----
// Pages are rendered from the in-memory document (unsaved edits included),
// teleported to <body>, and handed to the system print dialog. Printing in
// the app avoids shelling out to whatever the default PDF handler is.
const printOpen = ref(false);
const printRange = ref<"all" | "custom">("all");
const printCustom = ref("");
const printBusy = ref(false);
const printError = ref<string | null>(null);
const printPages = ref<{ url: string; w: number; h: number; key: string }[]>([]);

/** "1-3, 5" -> [0, 1, 2, 4]; throws a readable message on bad input. */
function parsePageRange(text: string, count: number): number[] {
  const out = new Set<number>();
  for (const part of text.split(",").map((p) => p.trim()).filter(Boolean)) {
    const m = part.match(/^(\d+)(?:\s*-\s*(\d+))?$/);
    if (!m) throw new Error(`"${part}" is not a page or range`);
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b < a || b > count) throw new Error(`Pages must be between 1 and ${count}`);
    for (let p = a; p <= b; p++) out.add(p - 1);
  }
  if (!out.size) throw new Error("Enter at least one page");
  return [...out].sort((x, y) => x - y);
}

function setPrintPageCss(css: string) {
  let el = document.getElementById("pdez-print-style");
  if (!el) {
    el = document.createElement("style");
    el.id = "pdez-print-style";
    document.head.appendChild(el);
  }
  el.textContent = css;
}

function clearPrintPages() {
  printPages.value = [];
  setPrintPageCss("");
}

async function doPrint() {
  if (!doc.value || printBusy.value) return;
  printError.value = null;
  let indices: number[];
  try {
    indices =
      printRange.value === "all"
        ? doc.value.pages.map((_, i) => i)
        : parsePageRange(printCustom.value, doc.value.page_count);
  } catch (e) {
    printError.value = (e as Error).message;
    return;
  }
  printBusy.value = true;
  try {
    // 200 DPI is sharp on paper; long jobs drop to 150 to bound memory.
    const dpi = indices.length > 40 ? 150 : 200;
    const pages: { url: string; w: number; h: number; key: string }[] = [];
    const sizes = new Map<string, { w: number; h: number }>();
    for (const i of indices) {
      const dims = doc.value.pages[i];
      const px = Math.round((dims.width / 72) * dpi);
      const r = await api.renderPage(doc.value.id, i, px, true);
      const w = Math.round(dims.width * 100) / 100;
      const h = Math.round(dims.height * 100) / 100;
      const key = `pz${Math.round(w)}x${Math.round(h)}`;
      sizes.set(key, { w, h });
      pages.push({ url: r.data_url, w, h, key });
    }
    setPrintPageCss(
      "@page { margin: 0; }\n" +
        [...sizes].map(([k, v]) => `@page ${k} { size: ${v.w}pt ${v.h}pt; margin: 0; }`).join("\n"),
    );
    printPages.value = pages;
    await nextTick();
    const imgs = Array.from(document.querySelectorAll<HTMLImageElement>(".pdez-print-root img"));
    await Promise.all(imgs.map((img) => img.decode().catch(() => undefined)));
    printOpen.value = false;
    window.print();
  } catch (e) {
    printError.value = String(e);
  } finally {
    printBusy.value = false;
  }
}

// ---- accessibility ----
const a11yOpen = ref(false);
const a11yBusy = ref(false);
const a11yError = ref<string | null>(null);
const a11yReport = ref<A11yReport | null>(null);
const a11yLang = ref("");
const a11yTitle = ref("");
const a11yFieldText = reactive<Record<string, string>>({});
const a11yFigText = reactive<Record<string, string>>({});

function a11yFailing(id: string): boolean {
  return a11yReport.value?.checks.some((c) => c.id === id && c.status === "fail") ?? false;
}

function resetA11yInputs(report: A11yReport) {
  a11yLang.value = report.lang ?? (navigator.language || "en-US");
  a11yTitle.value = report.title ?? title.value.replace(/\.pdf$/i, "");
  for (const k of Object.keys(a11yFieldText)) delete a11yFieldText[k];
  for (const k of Object.keys(a11yFigText)) delete a11yFigText[k];
}

async function runA11yCheck() {
  if (!doc.value || a11yBusy.value) return;
  a11yBusy.value = true;
  a11yError.value = null;
  try {
    const report = await api.checkAccessibility(doc.value.id);
    a11yReport.value = report;
    resetA11yInputs(report);
  } catch (e) {
    a11yError.value = String(e);
  } finally {
    a11yBusy.value = false;
  }
}

function openA11y() {
  a11yOpen.value = true;
  a11yReport.value = null;
  void runA11yCheck();
}

const a11yFixes = computed<A11yFixes>(() => {
  const r = a11yReport.value;
  return {
    lang: a11yFailing("lang") && a11yLang.value.trim() ? a11yLang.value.trim() : undefined,
    title: a11yFailing("title") && a11yTitle.value.trim() ? a11yTitle.value.trim() : undefined,
    display_title: a11yFailing("display_title"),
    tab_order: a11yFailing("tab_order"),
    field_descriptions: (r?.fields_missing_description ?? [])
      .map((f) => ({ name: f.name, text: (a11yFieldText[f.name] ?? "").trim() }))
      .filter((f) => f.text),
    figure_alts: (r?.figures_missing_alt ?? [])
      .map((f) => ({ obj: f.obj, gen: f.gen, text: (a11yFigText[`${f.obj}-${f.gen}`] ?? "").trim() }))
      .filter((f) => f.text),
  };
});

const a11yFixCount = computed(() => {
  const f = a11yFixes.value;
  return (
    (f.lang ? 1 : 0) +
    (f.title ? 1 : 0) +
    (f.display_title ? 1 : 0) +
    (f.tab_order ? 1 : 0) +
    f.field_descriptions.length +
    f.figure_alts.length
  );
});

async function applyA11yFixes() {
  if (!doc.value || a11yBusy.value || !a11yFixCount.value) return;
  a11yBusy.value = true;
  a11yError.value = null;
  try {
    const result = await api.fixAccessibility(doc.value.id, a11yFixes.value);
    applyInfo(result.info);
    dirty.value = true;
    a11yReport.value = result.report;
    resetA11yInputs(result.report);
    status.value = "Accessibility fixes applied — Save to keep them";
  } catch (e) {
    a11yError.value = String(e);
  } finally {
    a11yBusy.value = false;
  }
}

const compareOpen = ref(false);
const compareBusy = ref(false);
const compareError = ref<string | null>(null);
const compareResult = ref<PageDiff[]>([]);
const compareOtherName = ref("");

async function doCompare() {
  if (!doc.value || compareBusy.value) return;
  const picked = await open({
    title: "Compare against…",
    filters: [{ name: "PDF documents", extensions: ["pdf"] }],
    multiple: false,
  });
  if (typeof picked !== "string") return;
  const i = Math.max(picked.lastIndexOf("/"), picked.lastIndexOf("\\"));
  compareOtherName.value = i >= 0 ? picked.slice(i + 1) : picked;
  compareBusy.value = true;
  compareError.value = null;
  compareOpen.value = true;
  try {
    compareResult.value = await api.compareDocuments(doc.value.id, picked);
  } catch (e) {
    compareError.value = String(e);
  } finally {
    compareBusy.value = false;
  }
}

async function mergeFiles() {
  if (!doc.value || busy.value) return;
  const picked = await open({
    title: "Merge PDFs into this document",
    filters: [{ name: "PDF documents", extensions: ["pdf"] }],
    multiple: true,
  });
  const paths = Array.isArray(picked) ? picked : typeof picked === "string" ? [picked] : [];
  if (!paths.length) return;
  await mutate(() => api.mergeAppend(doc.value!.id, paths));
}

/** Write the document out. Stays unsaved when the user keeps the signature. */
async function writeDocument(path: string | null) {
  const id = doc.value!.id;
  const saved = await saveAsking(
    (endSignature) => api.saveDocument(id, path, endSignature),
    () =>
      confirm(
        "This file is digitally signed. Saving your changes means the signature will no longer be valid. Save anyway?",
        { title: "PD-EZ", kind: "warning", okLabel: "Save anyway", cancelLabel: "Cancel" },
      ),
  );
  if (!saved) return;
  doc.value = saved;
  dirty.value = false;
}

async function saveNow() {
  if (!doc.value || !dirty.value || busy.value) return;
  busy.value = true;
  try {
    await writeDocument(null);
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function saveAs() {
  if (!doc.value || busy.value) return;
  const target = await save({
    title: "Save PDF as",
    defaultPath: title.value,
    filters: [{ name: "PDF documents", extensions: ["pdf"] }],
  });
  if (!target) return;
  busy.value = true;
  try {
    await writeDocument(target);
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

/** Window close: text still in an open box is work too. */
function commitTyping(): Promise<string | null> {
  const field = fieldEditor.value;
  const object = objEditor.value;
  return applyDrafts([
    { apply: submitNote, restore: () => {} }, // puts its own text back
    { apply: submitFieldEditor, restore: () => (fieldEditor.value = field) },
    { apply: submitObjEditor, restore: () => (objEditor.value = object) },
  ]);
}

const openWork: OpenWork = {
  name: () => title.value,
  busy: () => busy.value || signing.value || addingTimestamp.value || a11yBusy.value,
  dirty: () => !!doc.value && dirty.value,
  commit: commitTyping,
  save: saveNow,
};
defineExpose({ openWork });

// ---- zoom + keyboard ----

function zoomIn() {
  const next = ZOOM_STEPS.find((z) => z > zoom.value + 0.001);
  if (next) zoom.value = next;
}
function zoomOut() {
  const next = [...ZOOM_STEPS].reverse().find((z) => z < zoom.value - 0.001);
  if (next) zoom.value = next;
}

function onKeydown(e: KeyboardEvent) {
  if (noteDraft.value || fieldEditor.value || objEditor.value) return; // typing in an overlay
  if (e.key === "Delete" && selectedObj.value) {
    void deleteSelectedObj();
    return;
  }
  if (e.ctrlKey && e.key.toLowerCase() === "f") {
    e.preventDefault();
    searchInput.value?.focus();
    return;
  }
  if (document.activeElement === searchInput.value) return; // typing a query
  if (e.ctrlKey && e.key.toLowerCase() === "p") {
    // Without this, WebView2 prints the app's own UI.
    e.preventDefault();
    if (doc.value) printOpen.value = true;
    return;
  }
  if (e.ctrlKey && e.key.toLowerCase() === "s") {
    e.preventDefault();
    e.shiftKey ? void saveAs() : void saveNow();
  } else if (e.ctrlKey && e.key.toLowerCase() === "z") {
    e.preventDefault();
    void undoAnnotation();
  } else if (e.key === "Enter" && polyDraft.value) {
    e.preventDefault();
    void finishPolyline();
  } else if (e.key === "Escape") {
    tool.value = "select";
    drag.value = null;
    polyDraft.value = null;
    selectedAnnot.value = null;
  } else if (e.key === "Delete" && selectedAnnot.value) {
    void deleteSelectedAnnot();
  } else if (e.key === "Delete" && selected.value.size) {
    void deleteSelection();
  }
}

onMounted(() => {
  pageObserver = makeObserver(scroller.value, visiblePages, renderPageIfStale, evictPage);
  thumbObserver = makeObserver(rail.value, visibleThumbs, renderThumbIfStale);
  window.addEventListener("keydown", onKeydown);
  // Drop the rendered print pages once the print dialog closes.
  window.addEventListener("afterprint", clearPrintPages);
  void loadSettings();
  if (props.openPath) {
    if (/\.(md|markdown)$/i.test(props.openPath)) emit("switch-kind", props.openPath);
    else void loadDocument(props.openPath);
  } else {
    void api.getLaunchFile().then((path) => {
      if (path && /\.pdf$/i.test(path)) void loadDocument(path);
    });
  }
});

onBeforeUnmount(() => {
  pageObserver?.disconnect();
  thumbObserver?.disconnect();
  window.removeEventListener("keydown", onKeydown);
  window.removeEventListener("afterprint", clearPrintPages);
  clearPrintPages();
  if (doc.value) void api.closeDocument(doc.value.id);
});
</script>

<template>
  <div class="viewer">
    <header class="toolbar">
      <button class="tools-toggle" :class="{ active: toolsOpen }" title="Show or hide the tools panel" @click="toolsOpen = !toolsOpen">
        Tools
      </button>
      <button class="iconbtn primary" title="Open PDF (file stays on this machine)" aria-label="Open PDF" @click="openFile">
        <Icon name="folder-open" />
      </button>
      <template v-if="doc">
        <button class="iconbtn" :disabled="!dirty || busy" title="Save (Ctrl+S)" aria-label="Save" @click="saveNow">
          <Icon name="save" />
        </button>
        <button class="iconbtn" :disabled="busy" title="Save as… (Ctrl+Shift+S)" aria-label="Save as" @click="saveAs">
          <Icon name="save-all" />
        </button>
        <button class="iconbtn" :disabled="busy" title="Print (Ctrl+P)" aria-label="Print" @click="printOpen = true">
          <Icon name="printer" />
        </button>
      </template>
      <div class="spacer"></div>
      <template v-if="doc">
        <input
          ref="searchInput"
          v-model="searchQuery"
          class="search"
          type="search"
          placeholder="Find… (Ctrl+F)"
          @keydown.enter.prevent="searchHits.length && searchQuery.trim() ? stepSearch(1) : runSearch()"
          @keydown.escape="((searchQuery = ''), (searchHits = []))"
          @input="searchHits = []"
        />
        <template v-if="searchTotal">
          <span class="meta">{{ searchCurrent + 1 }}/{{ searchTotal }}</span>
          <button class="iconbtn" aria-label="Previous match" title="Previous match" @click="stepSearch(-1)"><Icon name="chevron-left" /></button>
          <button class="iconbtn" aria-label="Next match" title="Next match" @click="stepSearch(1)"><Icon name="chevron-right" /></button>
        </template>
        <span class="divider"></span>
        <span class="doctitle" :title="doc.path">{{ title }}<i v-if="dirty"> •</i></span>
        <span class="meta">{{ doc.page_count }} {{ doc.page_count === 1 ? "page" : "pages" }}</span>
        <button class="iconbtn" aria-label="Zoom out" title="Zoom out" @click="zoomOut"><Icon name="minus" /></button>
        <span class="zoom">{{ Math.round(zoom * 100) }}%</span>
        <button class="iconbtn" aria-label="Zoom in" title="Zoom in" @click="zoomIn"><Icon name="plus" /></button>
      </template>
      <button class="iconbtn" title="Settings — network &amp; privacy" aria-label="Settings" @click="settingsOpen = true">
        <Icon name="settings" />
      </button>
    </header>

    <div v-if="settingsOpen" class="protect-modal" @pointerdown.self="settingsOpen = false">
      <div class="protect-card scan-card">
        <h2>Network &amp; privacy</h2>
        <p class="protect-hint">
          PD-EZ runs entirely on this machine. Nothing you open, edit, or save
          is ever uploaded. The only feature that can touch the network is the
          one below — off unless you turn it on here.
        </p>
        <div class="net-toggle">
          <label class="switch">
            <input
              type="checkbox"
              :checked="settings.allow_trusted_timestamp"
              @change="toggleSetting('allow_trusted_timestamp')"
            />
            <span class="switch-track"></span>
          </label>
          <div class="net-copy">
            <strong>Trusted timestamp</strong>
            <span>Lets the Sign panel's <em>Add trusted time</em> button make one call to a timestamp authority, proving <em>when</em> a signature was made (RFC&nbsp;3161). A signature is always valid without this — off means self-asserted time only.</span>
            <label class="tsa-url">
              Timestamp authority
              <input
                type="text"
                :value="settings.tsa_url"
                @change="setTsaUrl(($event.target as HTMLInputElement).value)"
              />
            </label>
          </div>
        </div>
        <p class="net-foot">
          Every online action is a button you press, labeled with exactly what it
          contacts. No telemetry, no accounts, no background calls — ever.
        </p>
        <div class="protect-actions">
          <span class="spacer"></span>
          <button class="primary" @click="settingsOpen = false">Done</button>
        </div>
      </div>
    </div>

    <div v-if="stampOpen && doc" class="protect-modal" @pointerdown.self="stampOpen = false">
      <div class="protect-card stamp-card">
        <h2>Watermark</h2>
        <div class="stamp-row">
          <input v-model="wmText" v-focus type="text" placeholder="Watermark text" />
        </div>
        <div class="stamp-row">
          <label>Size <input v-model.number="wmSize" type="number" min="8" max="300" /></label>
          <label>Opacity <input v-model.number="wmOpacity" type="range" min="5" max="100" /> {{ wmOpacity }}%</label>
          <label><input v-model="wmDiagonal" type="checkbox" /> Diagonal</label>
        </div>
        <div class="protect-actions">
          <span class="spacer"></span>
          <button class="primary" :disabled="!wmText.trim()" @click="applyWatermark">Apply watermark</button>
        </div>
        <hr />
        <h2>Header / Footer</h2>
        <div class="stamp-row">
          <select v-model="hfTop">
            <option :value="false">Footer (bottom)</option>
            <option :value="true">Header (top)</option>
          </select>
          <select v-model.number="hfAlign">
            <option :value="0">Left</option>
            <option :value="1">Center</option>
            <option :value="2">Right</option>
          </select>
        </div>
        <div class="stamp-row">
          <input v-model="hfTemplate" type="text" placeholder="Page {page} of {pages}" />
        </div>
        <p class="protect-hint">{page} and {pages} are replaced per page. Applies to all pages; reopen without saving to undo.</p>
        <div class="protect-actions">
          <button type="button" @click="stampOpen = false">Close</button>
          <span class="spacer"></span>
          <button class="primary" :disabled="!hfTemplate.trim()" @click="applyHeaderFooter">
            Apply {{ hfTop ? "header" : "footer" }}
          </button>
        </div>
      </div>
    </div>

    <div v-if="protectOpen && doc" class="protect-modal" @pointerdown.self="protectOpen = false">
      <form class="protect-card" @submit.prevent="applyProtect">
        <h2>{{ doc.has_password ? "Change or remove password" : "Password-protect this PDF" }}</h2>
        <p class="protect-hint">
          The file is encrypted with AES-256 when you save. Anyone opening it will need this
          password — there is no recovery if it's lost.
        </p>
        <input v-model="protectPw" v-focus type="password" placeholder="Password" />
        <input v-model="protectPw2" type="password" placeholder="Repeat password" />
        <p v-if="protectError" class="error">{{ protectError }}</p>
        <div class="protect-actions">
          <button v-if="doc.has_password" type="button" class="danger" @click="removeProtect">
            Remove password
          </button>
          <span class="spacer"></span>
          <button type="button" @click="protectOpen = false">Cancel</button>
          <button class="primary" type="submit">Set password</button>
        </div>
      </form>
    </div>

    <div v-if="exportOpen && doc" class="protect-modal" @pointerdown.self="exportOpen = false">
      <div class="protect-card">
        <h2>Export {{ title }}</h2>
        <div class="stamp-row">
          <select v-model="exportFormat">
            <option value="png">Pages → PNG images</option>
            <option value="jpeg">Pages → JPEG images</option>
            <option value="txt">Document → plain text</option>
          </select>
          <select v-if="exportFormat !== 'txt'" v-model.number="exportDpi">
            <option :value="96">96 DPI (screen)</option>
            <option :value="150">150 DPI (sharp)</option>
            <option :value="300">300 DPI (print)</option>
          </select>
        </div>
        <p class="protect-hint">
          {{ exportFormat === "txt"
            ? "All page text is written to one .txt file."
            : "One image per page, named after the document, into a folder you pick." }}
        </p>
        <div class="protect-actions">
          <button type="button" @click="exportOpen = false">Cancel</button>
          <span class="spacer"></span>
          <button class="primary" :disabled="busy" @click="runExport">Export…</button>
        </div>
      </div>
    </div>

    <div v-if="ocrOpen && doc" class="protect-modal" @pointerdown.self="ocrOpen = false">
      <div class="protect-card">
        <h2>Recognize text (OCR)</h2>
        <p class="protect-hint">
          Makes scanned documents searchable: every page is re-rendered as a 300&nbsp;DPI image
          with an invisible text layer (English). Highlights and form values are baked into the
          image. Best for scans — on born-digital PDFs you'd lose editable text, so only run it
          when search finds nothing.
        </p>
        <div class="protect-actions">
          <button type="button" @click="ocrOpen = false">Cancel</button>
          <span class="spacer"></span>
          <button class="primary" :disabled="busy" @click="runOcr">
            Recognize {{ doc.page_count }} {{ doc.page_count === 1 ? "page" : "pages" }}
          </button>
        </div>
      </div>
    </div>

    <div v-if="redactScanOpen && doc" class="protect-modal" @pointerdown.self="redactScanOpen = false">
      <div class="protect-card scan-card">
        <h2>Find sensitive data</h2>
        <p class="protect-hint">
          Scans every page for these patterns and marks each match for redaction. Nothing is
          removed until you Apply — review the list first.
        </p>
        <div class="scan-kinds">
          <label><input type="checkbox" v-model="redactKinds.SSN" /> Social Security numbers</label>
          <label><input type="checkbox" v-model="redactKinds.Email" /> Email addresses</label>
          <label><input type="checkbox" v-model="redactKinds.Card" /> Credit-card numbers</label>
          <label><input type="checkbox" v-model="redactKinds.Phone" /> Phone numbers</label>
        </div>
        <button class="primary scan-run" :disabled="scanning" @click="scanForPatterns">
          {{ scanning ? "Scanning…" : "Scan document" }}
        </button>

        <div v-if="redactMatches.length" class="scan-results">
          <p class="scan-count">{{ redactMatches.length }} match(es) found</p>
          <ul>
            <li v-for="(m, mi) in redactMatches" :key="'m' + mi">
              <label>
                <input type="checkbox" v-model="m.chosen" />
                <span class="scan-kind">{{ m.kind }}</span>
                <span class="scan-sample">{{ m.sample }}</span>
                <span class="scan-page">p.{{ m.page + 1 }}</span>
              </label>
            </li>
          </ul>
        </div>
        <p v-else-if="!scanning && redactMatches" class="scan-empty"></p>

        <div class="protect-actions">
          <button type="button" @click="((redactScanOpen = false), (redactMatches = []))">Cancel</button>
          <span class="spacer"></span>
          <button
            class="primary"
            :disabled="!redactMatches.some((m) => m.chosen)"
            @click="addChosenMatches"
          >
            Mark {{ redactMatches.filter((m) => m.chosen).length }} for redaction
          </button>
        </div>
      </div>
    </div>

    <div v-if="redactReport && doc" class="protect-modal" @pointerdown.self="redactReport = null">
      <div class="protect-card scan-card">
        <h2>Redaction report</h2>
        <p class="protect-hint">
          {{ reportRemovedTotal }} object(s) permanently removed across
          {{ redactReport.pages }} page(s) — {{ redactReport.removedText }} text,
          {{ redactReport.removedImages }} image(s), {{ redactReport.removedNotes }} note(s) or mark(s),
          {{ redactReport.removedLinks }} link(s), {{ redactReport.removedFields }} form field(s),
          {{ redactReport.removedOther }} other.
        </p>

        <template v-if="redactReport.verify">
          <p v-if="reportUnchecked" class="report-bad">
            ⚠ NOT fully verified: {{ reportUnchecked }}. Check the file yourself before you send it.
          </p>
          <p :class="reportLeftover ? 'report-bad' : reportUnchecked ? 'report-warn' : 'report-ok'">
            {{ reportLeftover
              ? "⚠ Something is still readable under a redacted area — do NOT send this file:"
              : reportUnchecked
              ? "Nothing was found under the redacted areas in the parts that could be checked."
              : "✓ Verified: no text, note, link or form field is left under the redacted areas." }}
          </p>
          <ul v-if="reportLeftover" class="report-list">
            <li v-for="(l, i) in redactReport.verify.leftover" :key="'lo' + i">
              p.{{ l.page + 1 }} — {{ l.sample }}
            </li>
            <li v-for="(l, i) in redactReport.verify.leftover_annotations" :key="'la' + i">
              p.{{ l.page + 1 }} — {{ l.kind }}
            </li>
          </ul>

          <p :class="redactReport.verify.remaining_matches.length || reportUnchecked ? 'report-warn' : 'report-ok'">
            {{ redactReport.verify.remaining_matches.length
              ? `⚠ A fresh scan still finds ${redactReport.verify.remaining_matches.length} sensitive pattern(s) elsewhere in the document — left unmarked or never scanned:`
              : reportUnchecked
              ? "A fresh scan finds no sensitive patterns in the parts that could be checked."
              : "✓ Verified: a fresh scan of the page text in the whole document finds no SSNs, emails, card numbers, or phone numbers." }}
          </p>
          <ul v-if="redactReport.verify.remaining_matches.length" class="report-list">
            <li v-for="(m, i) in redactReport.verify.remaining_matches" :key="'rm' + i">
              <span class="scan-kind">{{ m.kind }}</span>
              <span class="scan-sample">{{ m.sample }}</span>
              <span class="scan-page">p.{{ m.page + 1 }}</span>
            </li>
          </ul>
        </template>
        <p v-else class="error">Verification could not run: {{ redactReport.verifyError }}</p>

        <div class="report-checklist">
          <p><strong>Before you send this file, check yourself:</strong></p>
          <ul>
            <li>Save first — the file on disk only changes when you save.</li>
            <li>This check is not certified for legal, medical, or classified material.</li>
            <li>
              Document properties (title, author, other metadata), bookmarks and attached files
              are not scanned.
            </li>
            <li>
              The scan for sensitive patterns does not read notes, link addresses or form values
              outside the boxes you drew.
            </li>
            <li>
              The scan reads the text layer only — words inside pictures or un-OCR'd
              scanned pages are invisible to it. Run OCR first on scanned documents,
              then re-scan.
            </li>
          </ul>
        </div>

        <div class="protect-actions">
          <button type="button" @click="redactReport = null">Close</button>
          <span class="spacer"></span>
          <button class="primary" :disabled="!dirty || busy" @click="((redactReport = null), saveNow())">
            Save now
          </button>
        </div>
      </div>
    </div>

    <div v-if="printOpen && doc" class="protect-modal" @pointerdown.self="printOpen = false">
      <form class="protect-card" @submit.prevent="doPrint">
        <h2>Print {{ title }}</h2>
        <label class="print-choice">
          <input v-model="printRange" type="radio" value="all" /> All pages ({{ doc.page_count }})
        </label>
        <label class="print-choice">
          <input v-model="printRange" type="radio" value="custom" /> Pages
          <input
            v-model="printCustom"
            type="text"
            placeholder="e.g. 1-3, 5"
            aria-label="Pages to print"
            @focus="printRange = 'custom'"
          />
        </label>
        <p class="protect-hint">
          Prints what you see, including unsaved edits and annotations. Your printer's own
          dialog opens next.
        </p>
        <p v-if="printError" class="error">{{ printError }}</p>
        <div class="protect-actions">
          <span class="spacer"></span>
          <button type="button" @click="printOpen = false">Cancel</button>
          <button class="primary" type="submit" :disabled="printBusy">
            {{ printBusy ? "Preparing pages…" : "Print" }}
          </button>
        </div>
      </form>
    </div>

    <div v-if="a11yOpen && doc" class="protect-modal" @pointerdown.self="a11yOpen = false">
      <div class="protect-card scan-card a11y-card" role="dialog" aria-labelledby="a11y-title">
        <h2 id="a11y-title">Accessibility check</h2>
        <p class="protect-hint">
          Checks the basics a screen reader needs. Passing them does not make a file fully
          accessible or compliant with any standard: reading order, headings and whether alt
          text is meaningful still need a person to review.
        </p>
        <p v-if="a11yBusy && !a11yReport" class="protect-hint">Checking…</p>
        <ul v-if="a11yReport" class="a11y-list">
          <li v-for="c in a11yReport.checks" :key="c.id" :class="'a11y-' + c.status">
            <span class="a11y-mark" aria-hidden="true">{{
              c.status === "pass" ? "✓" : c.status === "fail" ? "✗" : "!"
            }}</span>
            <div class="a11y-body">
              <strong>{{ c.label }}</strong>
              <span class="sr-only">{{
                c.status === "pass" ? "passed" : c.status === "fail" ? "failed" : "warning"
              }}.</span>
              <span class="a11y-detail">{{ c.detail }}</span>
              <input
                v-if="c.id === 'lang' && c.status === 'fail'"
                v-model="a11yLang"
                placeholder="Language tag, e.g. en-US"
                aria-label="Document language"
              />
              <input
                v-if="c.id === 'title' && c.status === 'fail'"
                v-model="a11yTitle"
                placeholder="Document title"
                aria-label="Document title"
              />
              <template v-if="c.id === 'fields' && c.status === 'fail'">
                <label v-for="f in a11yReport.fields_missing_description" :key="f.name" class="a11y-item">
                  <span>{{ f.name }}<template v-if="f.page"> (p.{{ f.page }})</template></span>
                  <input v-model="a11yFieldText[f.name]" placeholder="What a reader should hear" />
                </label>
              </template>
              <template v-if="c.id === 'figures' && c.status === 'fail'">
                <label
                  v-for="(f, i) in a11yReport.figures_missing_alt"
                  :key="f.obj + '-' + f.gen"
                  class="a11y-item"
                >
                  <span>Figure {{ i + 1 }}<template v-if="f.page"> (p.{{ f.page }})</template></span>
                  <input v-model="a11yFigText[f.obj + '-' + f.gen]" placeholder="Describe the image" />
                </label>
              </template>
            </div>
          </li>
        </ul>
        <p v-if="a11yReport?.signed" class="report-warn">
          This file is signed. Changing it would break the signature, so PD-EZ won't fix it.
          Fix accessibility before signing.
        </p>
        <p v-if="a11yError" class="error">{{ a11yError }}</p>
        <div class="protect-actions">
          <button type="button" @click="a11yOpen = false">Close</button>
          <span class="spacer"></span>
          <button type="button" :disabled="a11yBusy" @click="runA11yCheck">Check again</button>
          <button
            class="primary"
            :disabled="a11yBusy || !a11yFixCount || a11yReport?.signed"
            @click="applyA11yFixes"
          >
            {{ a11yBusy && a11yReport ? "Fixing…" : `Fix ${a11yFixCount} item${a11yFixCount === 1 ? "" : "s"}` }}
          </button>
        </div>
      </div>
    </div>

    <Teleport to="body">
      <div v-if="printPages.length" class="pdez-print-root" aria-hidden="true">
        <div
          v-for="(p, i) in printPages"
          :key="i"
          class="pdez-print-page"
          :style="{ page: p.key, width: p.w + 'pt', height: p.h + 'pt' }"
        >
          <img :src="p.url" alt="" />
        </div>
      </div>
    </Teleport>

    <div v-if="compareOpen" class="protect-modal" @pointerdown.self="compareOpen = false">
      <div class="protect-card scan-card compare-card">
        <h2>Compare with {{ compareOtherName }}</h2>
        <p v-if="compareBusy" class="protect-hint">Reading both documents…</p>
        <p v-else-if="compareError" class="error">{{ compareError }}</p>
        <template v-else>
          <p class="protect-hint">
            {{ compareResult.filter((p) => p.changed).length }} of
            {{ compareResult.length }} page(s) differ. Pages are compared by
            position (page 1 vs page 1, and so on).
          </p>
          <div class="compare-pages">
            <div v-for="p in compareResult.filter((p) => p.changed)" :key="p.page" class="compare-page">
              <p class="compare-page-label">Page {{ p.page + 1 }}</p>
              <p class="compare-text">
                <span
                  v-for="(s, i) in p.segments"
                  :key="i"
                  :class="s.op === 'insert' ? 'diff-insert' : 'diff-delete'"
                  >{{ s.text }}</span
                >
              </p>
            </div>
            <p v-if="!compareResult.some((p) => p.changed)" class="scan-empty">
              No differences found — the documents read identically.
            </p>
          </div>
        </template>
        <div class="protect-actions">
          <span class="spacer"></span>
          <button class="primary" @click="compareOpen = false">Close</button>
        </div>
      </div>
    </div>

    <div v-if="signOpen && doc" class="protect-modal" @pointerdown.self="signOpen = false">
      <div class="protect-card scan-card">
        <h2>Sign this PDF</h2>
        <p class="protect-hint">
          Adds a cryptographic PAdES signature. Signing happens entirely on
          this machine — with a Windows store certificate the private key never
          leaves Windows (or the TPM/smart card it lives on). Editing the
          document after signing will break the signature.
        </p>
        <label class="sign-source">
          <input v-model="signSource" type="radio" value="store" />
          <span>Windows certificate store</span>
        </label>
        <select
          v-if="signSource === 'store'"
          v-model="storeThumbprint"
          class="sign-cert"
          :disabled="!storeCerts.length"
        >
          <option v-if="!storeCerts.length" value="">No certificates with a private key found</option>
          <option v-for="c in storeCerts" :key="c.thumbprint" :value="c.thumbprint" :disabled="!c.rsa">
            {{ certLabel(c) }}
          </option>
        </select>
        <label class="sign-source">
          <input v-model="signSource" type="radio" value="pfx" />
          <span>Digital ID file (.pfx / .p12)</span>
        </label>
        <template v-if="signSource === 'pfx'">
          <button class="sign-pick" @click="choosePfx">
            <Icon name="lock" /> {{ signPfxPath ? signPfxName : "Choose digital ID (.pfx)…" }}
          </button>
          <input v-model="signPassword" type="password" placeholder="Digital ID password" />
        </template>
        <input v-model="signName" type="text" placeholder="Name (optional)" />
        <input v-model="signReason" type="text" placeholder="Reason, e.g. “I approve this document” (optional)" />
        <input v-model="signLocation" type="text" placeholder="Location (optional)" />
        <p v-if="signError" class="error">{{ signError }}</p>
        <div class="protect-actions">
          <button type="button" @click="signOpen = false">Cancel</button>
          <span class="spacer"></span>
          <button
            class="primary"
            :disabled="signing || (signSource === 'pfx' ? !signPfxPath : !storeThumbprint)"
            @click="doSign"
          >
            {{ signing ? "Signing…" : "Sign &amp; save as…" }}
          </button>
        </div>
        <hr />
        <h2>Add trusted time</h2>
        <p class="protect-hint">
          Upgrades this document's existing signature to prove <em>when</em> it
          was made (RFC&nbsp;3161), by contacting
          <code>{{ settings.tsa_url }}</code> once. Works on a PDF that's
          already signed — sign offline now, come back and add trusted time
          whenever you're online. Requires the toggle in
          <strong>Settings → Network &amp; privacy</strong> to be on.
        </p>
        <p v-if="timestampError" class="error">{{ timestampError }}</p>
        <div class="protect-actions">
          <span class="spacer"></span>
          <button
            class="primary"
            :disabled="addingTimestamp || !settings.allow_trusted_timestamp"
            @click="doAddTrustedTimestamp"
          >
            {{ addingTimestamp ? "Contacting timestamp authority…" : "Add trusted time" }}
          </button>
        </div>
      </div>
    </div>

    <div v-if="tool === 'redact' && doc" class="redact-bar">
      <Icon name="square-dashed" />
      <span class="redact-msg">
        Drag boxes over anything to remove — {{ redactCount }} marked
      </span>
      <button class="ghost" :disabled="busy" @click="((redactScanOpen = true), (redactMatches = []))">
        <Icon name="shield-alert" /> Find sensitive data
      </button>
      <button class="ghost" :disabled="!redactCount || busy" @click="pendingRedactions = []">
        Clear
      </button>
      <button class="danger" :disabled="!redactCount || busy" @click="applyRedactions">
        Apply &amp; remove
      </button>
    </div>

    <div class="body">
      <aside v-if="toolsOpen" class="tools-panel">
        <p class="tools-title">All tools</p>
        <button class="tool-item" :disabled="!doc" @click="railOpen = !railOpen">
          <Icon name="layout-grid" /> Organize pages
          <span v-if="railOpen && doc" class="tool-state">shown</span>
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="mergeFiles">
          <Icon name="merge" /> Combine files
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="compressDoc">
          <Icon name="shrink" /> Compress a PDF
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="((protectOpen = true), (protectError = null))">
          <Icon :name="doc?.has_password ? 'lock' : 'lock-open'" /> Protect a PDF
          <span v-if="doc?.has_password" class="tool-state">on</span>
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="stampOpen = true">
          <Icon name="stamp" /> Watermark &amp; stamps
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="tool = tool === 'edit' ? 'select' : 'edit'">
          <Icon name="type" /> Edit a PDF
          <span v-if="tool === 'edit'" class="tool-state">on</span>
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="exportOpen = true">
          <Icon name="export" /> Export a PDF
        </button>
        <button class="tool-item" :disabled="busy" @click="createFromImages">
          <Icon name="image" /> Create from images
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="ocrOpen = true">
          <Icon name="scan-text" /> Scan &amp; OCR
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="tool = tool === 'redact' ? 'select' : 'redact'">
          <Icon name="square-dashed" /> Redact
          <span v-if="tool === 'redact'" class="tool-state">on</span>
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="((signOpen = true), (signError = null))">
          <Icon name="pen-tool" /> Sign
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="openA11y">
          <Icon name="accessibility" /> Accessibility check
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="printOpen = true">
          <Icon name="printer" /> Print
        </button>
        <button class="tool-item" :disabled="!doc || busy" @click="doCompare">
          <Icon name="diff" /> Compare with…
        </button>
      </aside>

      <aside v-if="doc && railOpen" ref="rail" class="rail">
        <div class="rail-head">
          <span v-if="!selected.size" class="rail-label">Pages</span>
          <template v-else>
            <span class="rail-label">{{ selected.size }} selected</span>
            <button class="iconbtn" :disabled="busy" title="Rotate left" aria-label="Rotate left" @click="rotateSelection(-1)"><Icon name="rotate-ccw" /></button>
            <button class="iconbtn" :disabled="busy" title="Rotate right" aria-label="Rotate right" @click="rotateSelection(1)"><Icon name="rotate-cw" /></button>
            <button class="iconbtn" :disabled="busy" title="Delete pages" aria-label="Delete pages" @click="deleteSelection"><Icon name="trash" /></button>
          </template>
        </div>
        <div
          v-for="(thumb, index) in thumbs"
          :key="index"
          :ref="(el) => observeThumb(el as Element | null, index)"
          class="thumb"
          :class="{
            selected: selected.has(index),
            dragover: dragOver === index && dragFrom !== null && dragFrom !== index,
          }"
          draggable="true"
          @click="toggleSelect(index, $event)"
          @dragstart="dragFrom = index"
          @dragover.prevent="dragOver = index"
          @dragleave="dragOver === index && (dragOver = null)"
          @drop.prevent="onDrop(index)"
          @dragend="((dragFrom = null), (dragOver = null))"
        >
          <div class="thumbpage" :style="{ height: thumbHeight(index) + 'px' }">
            <img v-if="thumb.url" :src="thumb.url" :alt="`Page ${index + 1}`" draggable="false" />
          </div>
          <span class="thumbnum">{{ index + 1 }}</span>
        </div>
      </aside>

      <div v-if="doc" class="quicktools">
        <button class="iconbtn" :class="{ active: tool === 'select' }" title="Select — click marks or form fields (Esc)" aria-label="Select tool"
          @click="((tool = 'select'), (selectedAnnot = null))"><Icon name="pointer" /></button>
        <button class="iconbtn" :class="{ active: tool === 'highlight' }" title="Highlight — drag over text" aria-label="Highlight tool"
          @click="tool = tool === 'highlight' ? 'select' : 'highlight'"><Icon name="highlighter" /></button>
        <button class="iconbtn" :class="{ active: tool === 'note' }" title="Note — click the page" aria-label="Note tool"
          @click="tool = tool === 'note' ? 'select' : 'note'"><Icon name="sticky-note" /></button>
        <button class="iconbtn" :class="{ active: tool === 'ink' }" title="Draw freehand (Ctrl+Z undoes)" aria-label="Draw tool"
          @click="tool = tool === 'ink' ? 'select' : 'ink'"><Icon name="pen" /></button>
        <button class="iconbtn" :class="{ active: tool === 'arrow' }" title="Arrow — drag from tail to tip" aria-label="Arrow tool"
          @click="tool = tool === 'arrow' ? 'select' : 'arrow'"><Icon name="arrow-up-right" /></button>
        <button class="iconbtn" :class="{ active: tool === 'polyline' }" title="Polyline — click points, Enter or double-click to finish" aria-label="Polyline tool"
          @click="tool = tool === 'polyline' ? 'select' : 'polyline'"><Icon name="spline" /></button>
        <button class="iconbtn" :class="{ active: tool === 'edit' }" title="Edit — click page text to rewrite it, images to delete" aria-label="Edit tool"
          @click="tool = tool === 'edit' ? 'select' : 'edit'"><Icon name="type" /></button>
        <button class="iconbtn" :class="{ active: tool === 'redact' }" title="Redact — drag boxes over content to remove it" aria-label="Redact tool"
          @click="tool = tool === 'redact' ? 'select' : 'redact'"><Icon name="square-dashed" /></button>
      </div>

      <div ref="scroller" class="well">
        <div v-if="needsPassword" class="notice">
          <p>This PDF is password protected.</p>
          <form @submit.prevent="submitPassword">
            <input v-model="password" type="password" placeholder="Password" autofocus />
            <button class="primary" type="submit">Unlock</button>
          </form>
          <p v-if="error" class="error">{{ error }}</p>
        </div>

        <div v-else-if="!doc" class="notice empty">
          <p class="brand">Zuga<span>PDF</span></p>
          <p>Open a PDF to get started. Everything happens on this machine.</p>
          <p v-if="error" class="error">{{ error }}</p>
        </div>

        <template v-else>
          <p v-if="error" class="error inline-error">{{ error }}</p>
          <p v-if="status" class="status inline-error">{{ status }}</p>
          <div
            v-for="(page, index) in pages"
            :key="index"
            :ref="(el) => observePage(el as Element | null, index)"
            class="page"
            :class="{ selected: selected.has(index), annotating: tool !== 'select' }"
            :style="{ width: cssWidth(index) + 'px', height: cssHeight(index) + 'px' }"
            @pointerdown="onPagePointerDown($event, index)"
            @pointermove="onPagePointerMove($event, index)"
            @pointerup="onPagePointerUp(index)"
            @dblclick="tool === 'polyline' && finishPolyline()"
          >
            <img v-if="page.url" :src="page.url" :alt="`Page ${index + 1}`" draggable="false" />
            <span v-else class="pagenum">{{ index + 1 }}</span>

            <div
              v-if="drag && drag.page === index && tool === 'highlight'"
              class="live-highlight"
              :style="{
                left: Math.min(drag.startX, drag.x) + 'px',
                top: Math.min(drag.startY, drag.y) + 'px',
                width: Math.abs(drag.x - drag.startX) + 'px',
                height: Math.abs(drag.y - drag.startY) + 'px',
              }"
            ></div>
            <svg v-if="drag && drag.page === index && tool === 'ink'" class="live-ink">
              <polyline :points="drag.points.map((p) => p.join(',')).join(' ')" />
            </svg>
            <svg v-if="drag && drag.page === index && tool === 'arrow'" class="live-ink">
              <polyline
                v-for="(st, i) in arrowStrokes([drag.startX, drag.startY], [drag.x, drag.y], ARROW_HEAD_PT * POINTS_TO_CSS * zoom)"
                :key="i"
                :points="st.map((p) => p.join(',')).join(' ')"
              />
            </svg>
            <svg v-if="polyDraft && polyDraft.page === index" class="live-ink">
              <polyline :points="[...polyDraft.points, [polyDraft.x, polyDraft.y]].map((p) => p.join(',')).join(' ')" />
            </svg>
            <div
              v-if="drag && drag.page === index && tool === 'redact'"
              class="live-redact"
              :style="{
                left: Math.min(drag.startX, drag.x) + 'px',
                top: Math.min(drag.startY, drag.y) + 'px',
                width: Math.abs(drag.x - drag.startX) + 'px',
                height: Math.abs(drag.y - drag.startY) + 'px',
              }"
            ></div>

            <template v-for="(r, ri) in pendingRedactions" :key="'r' + ri">
              <div v-if="r.page === index" class="pending-redact" :style="redactCss(r)">
                <button
                  v-if="tool === 'redact'"
                  class="annot-delete"
                  title="Remove this redaction mark"
                  @pointerdown.stop
                  @click.stop="removePendingRedaction(r)"
                ><Icon name="x" /></button>
              </div>
            </template>

            <template v-for="f in fieldsByPage.get(index) ?? []" :key="'f' + f.index">
              <div
                v-if="tool === 'select' && !(fieldEditor && fieldEditor.page === index && fieldEditor.index === f.index)"
                class="field-tint"
                :class="{ done: f.kind === 'Text' ? f.value.length > 0 : f.checked }"
                :style="fieldCss(f)"
                :title="f.name || f.kind"
              >
                <svg
                  v-if="f.checked && f.kind !== 'Text'"
                  class="checkmark"
                  viewBox="0 0 24 24"
                  aria-hidden="true"
                >
                  <path d="M4 13 L10 19 L20 6" />
                </svg>
              </div>
            </template>

            <input
              v-if="fieldEditor && fieldEditor.page === index"
              :key="fieldEditor.page + ':' + fieldEditor.index"
              :data-fid="fieldEditor.page + ':' + fieldEditor.index"
              class="field-editor"
              v-model="fieldEditor.value"
              :style="fieldEditor.css"
              v-focus
              @pointerdown.stop
              @keydown.enter.prevent="moveEditor(1)"
              @keydown.tab.exact.prevent="moveEditor(1)"
              @keydown.shift.tab.prevent="moveEditor(-1)"
              @keydown.escape="fieldEditor = null"
              @blur="onEditorBlur"
            />

            <template v-if="tool === 'edit'">
              <div
                v-for="o in objectsByPage.get(index) ?? []"
                :key="'o' + o.index"
                class="obj-outline"
                :class="{ image: o.kind === 'Image' }"
                :style="objCss(o)"
              ></div>
            </template>

            <input
              v-if="objEditor && objEditor.page === index"
              :key="'oe' + objEditor.page + ':' + objEditor.index"
              :data-oid="objEditor.page + ':' + objEditor.index"
              class="obj-editor"
              v-model="objEditor.value"
              :style="{ ...objEditor.css, fontSize: objEditor.fontPx + 'px' }"
              v-focus
              @pointerdown.stop
              @keydown.enter.prevent="submitObjEditor"
              @keydown.escape="objEditor = null"
              @blur="onObjEditorBlur"
            />

            <div
              v-if="selectedObj && selectedObj.page === index"
              class="annot-selection"
              :style="selectedObj.css"
            >
              <button
                class="annot-delete"
                :title="`Delete ${selectedObj.kind.toLowerCase()} (Del)`"
                @pointerdown.stop
                @click.stop="deleteSelectedObj"
              ><Icon name="x" /></button>
            </div>

            <template v-for="(h, hi) in searchHits" :key="'s' + hi">
              <div
                v-if="h.page === index"
                class="search-hit"
                :class="{ current: h.hit === searchCurrent }"
                :style="hitCss(h)"
              ></div>
            </template>

            <div
              v-if="selectedAnnot && selectedAnnot.page === index"
              class="annot-selection"
              :style="{
                left: selectedAnnot.css.left + 'px',
                top: selectedAnnot.css.top + 'px',
                width: selectedAnnot.css.width + 'px',
                height: selectedAnnot.css.height + 'px',
              }"
            >
              <button
                class="annot-delete"
                :title="`Delete ${selectedAnnot.kind.toLowerCase()} (Del)`"
                @pointerdown.stop
                @click.stop="deleteSelectedAnnot"
              ><Icon name="x" /></button>
            </div>

            <template v-for="mark in pendingMarks" :key="mark.key">
              <div
                v-if="mark.page === index && mark.rect"
                class="live-highlight"
                :style="{
                  left: mark.rect.left + 'px',
                  top: mark.rect.top + 'px',
                  width: mark.rect.width + 'px',
                  height: mark.rect.height + 'px',
                }"
              ></div>
              <svg v-if="mark.page === index && mark.points" class="live-ink">
                <polyline :points="mark.points.map((p) => p.join(',')).join(' ')" />
              </svg>
              <svg v-if="mark.page === index && mark.strokes" class="live-ink">
                <polyline v-for="(st, i) in mark.strokes" :key="i" :points="st.map((p) => p.join(',')).join(' ')" />
              </svg>
            </template>

            <form
              v-if="noteDraft && noteDraft.page === index"
              class="note-draft"
              :style="{ left: noteDraft.x + 'px', top: noteDraft.y + 'px' }"
              @submit.prevent="submitNote"
              @pointerdown.stop
            >
              <textarea
                v-model="noteDraft.text"
                rows="3"
                placeholder="Note text…"
                v-focus
                @keydown.enter.exact.prevent="submitNote"
                @keydown.escape="noteDraft = null"
              ></textarea>
              <div class="note-actions">
                <button type="button" @click="noteDraft = null">Cancel</button>
                <button class="primary" type="submit" :disabled="!noteDraft.text.trim()">
                  Add note
                </button>
              </div>
            </form>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>

<style scoped>
.viewer {
  height: 100%;
  display: flex;
  flex-direction: column;
}
.toolbar {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.75rem;
  border-bottom: 1px solid var(--chrome-line);
  flex: none;
}
.divider {
  width: 1px;
  height: 1.4rem;
  background: var(--chrome-line);
}
.doctitle {
  font-weight: 600;
  font-size: 0.9rem;
  max-width: 20rem;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.doctitle i {
  color: var(--accent);
  font-style: normal;
}
.meta { color: var(--text-dim); font-size: 0.8rem; }
.spacer { flex: 1; }
.zoom {
  font-family: var(--mono);
  font-size: 0.8rem;
  min-width: 3.2rem;
  text-align: center;
  font-variant-numeric: tabular-nums;
}
.body {
  flex: 1;
  display: flex;
  min-height: 0;
  position: relative;
}
.tools-toggle {
  font-size: 0.85rem;
  font-weight: 600;
}
.tools-panel {
  flex: none;
  width: 15rem;
  border-right: 1px solid var(--chrome-line);
  padding: 0.9rem 0.75rem;
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  overflow-y: auto;
}
.tools-title {
  font-family: var(--mono);
  font-size: 0.7rem;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--text-dim);
  margin: 0 0 0.4rem 0.25rem;
}
.tool-item {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  text-align: left;
  background: none;
  border: none;
  border-radius: 6px;
  padding: 0.5rem 0.6rem;
  font-size: 0.88rem;
}
.tool-item:hover:not(:disabled) { background: var(--chrome-raised); border: none; }
.tool-item .lucide { color: var(--accent); }
.tool-state {
  margin-left: auto;
  font-family: var(--mono);
  font-size: 0.65rem;
  color: var(--ok);
  text-transform: uppercase;
}
.tools-soon {
  margin: 0.75rem 0.25rem 0;
  font-size: 0.72rem;
  color: var(--text-dim);
  line-height: 1.5;
}
.quicktools {
  position: absolute;
  z-index: 10;
  top: 1rem;
  left: calc(100% - 4rem);
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  background: var(--chrome);
  border: 1px solid var(--chrome-line);
  border-radius: 8px;
  padding: 0.3rem;
  box-shadow: 0 4px 14px rgba(0, 0, 0, 0.4);
}
.rail-head {
  display: flex;
  align-items: center;
  gap: 0.25rem;
  min-height: 2.2rem;
  padding-bottom: 0.35rem;
}
.rail-label {
  flex: 1;
  font-family: var(--mono);
  font-size: 0.7rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-dim);
}
.rail {
  flex: none;
  width: 172px;
  overflow-y: auto;
  border-right: 1px solid var(--chrome-line);
  padding: 0.75rem;
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
}
.thumb {
  border-radius: 8px;
  padding: 0.4rem 0.4rem 0.1rem;
  cursor: pointer;
  text-align: center;
}
.thumb:hover { background: var(--chrome-raised); }
.thumb.selected { background: var(--chrome-raised); }
/* The highlight is an even ring around the page image itself, not the
   padded box — reads as "this page", not "this cell". */
.thumb.selected .thumbpage { outline: 2px solid var(--accent); outline-offset: 2px; }
.thumb.dragover .thumbpage { outline: 2px solid var(--ok); outline-offset: 2px; }
.thumb.selected .thumbnum { color: var(--accent); }
.thumbpage {
  width: 132px;
  margin: 0 auto;
  background: #fff;
  border-radius: 2px;
  box-shadow: 0 1px 5px rgba(0, 0, 0, 0.4);
  overflow: hidden;
}
.thumbpage img { width: 100%; height: 100%; display: block; }
.thumbnum {
  font-family: var(--mono);
  font-size: 0.7rem;
  color: var(--text-dim);
  line-height: 1.6;
}
.well {
  flex: 1;
  overflow: auto;
  background: var(--well);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 1.25rem;
  padding: 1.5rem;
}
.page {
  flex: none;
  position: relative;
  background: #fff;
  box-shadow: 0 2px 12px rgba(0, 0, 0, 0.45);
  border-radius: 2px;
  display: grid;
  place-items: center;
}
.page.annotating { cursor: crosshair; }
.page.annotating img { pointer-events: none; }
.live-highlight {
  position: absolute;
  background: rgba(255, 220, 60, 0.4);
  pointer-events: none;
}
.live-ink {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
}
.live-ink polyline {
  fill: none;
  stroke: #2b4acb;
  stroke-width: 2.5;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.live-redact {
  position: absolute;
  background: rgba(20, 20, 20, 0.55);
  outline: 1.5px solid var(--danger);
  pointer-events: none;
}
.pending-redact {
  position: absolute;
  background: #111;
  outline: 1.5px solid var(--danger);
  border-radius: 1px;
  pointer-events: none;
}
.pending-redact .annot-delete {
  top: -0.7rem;
  right: -0.7rem;
  width: 1.3rem;
  height: 1.3rem;
}
.note-draft {
  position: absolute;
  z-index: 5;
  background: var(--chrome);
  border: 1px solid var(--chrome-line);
  border-radius: 8px;
  padding: 0.5rem;
  width: 15rem;
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.5);
}
.note-draft textarea {
  width: 100%;
  font: inherit;
  font-size: 0.85rem;
  background: var(--chrome-raised);
  color: var(--text);
  border: 1px solid var(--chrome-line);
  border-radius: 6px;
  padding: 0.35rem 0.5rem;
  resize: vertical;
}
.search {
  font: inherit;
  font-size: 0.85rem;
  width: 11rem;
  background: var(--chrome-raised);
  color: var(--text);
  border: 1px solid var(--chrome-line);
  border-radius: 6px;
  padding: 0.3rem 0.6rem;
}
.search:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.iconbtn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 2.1rem;
  height: 2.1rem;
  padding: 0;
  font-size: 0.95rem;
}
.stamp-card { width: 26rem; }
.stamp-card hr { border: none; border-top: 1px solid var(--chrome-line); margin: 0.75rem 0 0.25rem; }
.stamp-row { display: flex; gap: 0.75rem; align-items: center; flex-wrap: wrap; }
.stamp-row label { display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.85rem; color: var(--text-dim); }
.stamp-row input[type="number"] { width: 4.5rem; }
.stamp-row input[type="text"] { flex: 1; }
.stamp-row select {
  font: inherit;
  background: var(--chrome-raised);
  color: var(--text);
  border: 1px solid var(--chrome-line);
  border-radius: 6px;
  padding: 0.35rem 0.5rem;
}
.protect-modal {
  position: fixed;
  inset: 0;
  z-index: 20;
  background: rgba(10, 13, 20, 0.6);
  display: grid;
  place-items: center;
}
.protect-card {
  background: var(--chrome);
  border: 1px solid var(--chrome-line);
  border-radius: 10px;
  padding: 1.5rem 1.75rem;
  width: 24rem;
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
}
.protect-card h2 { font-size: 1.05rem; margin: 0; font-family: var(--sans); }
.protect-hint { color: var(--text-dim); font-size: 0.82rem; margin: 0 0 0.4rem; }
.protect-card input {
  font: inherit;
  background: var(--chrome-raised);
  color: var(--text);
  border: 1px solid var(--chrome-line);
  border-radius: 6px;
  padding: 0.4rem 0.6rem;
}
.protect-actions { display: flex; gap: 0.5rem; margin-top: 0.5rem; align-items: center; }
.protect-actions .spacer { flex: 1; }
button.danger { color: var(--danger); }

/* redaction */
.redact-bar {
  position: fixed;
  bottom: 1.1rem;
  left: 50%;
  transform: translateX(-50%);
  z-index: 15;
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.4rem 0.6rem 0.4rem 0.75rem;
  background: var(--chrome);
  border: 1px solid var(--chrome-line);
  border-radius: 10px;
  box-shadow: 0 6px 22px rgba(0, 0, 0, 0.35);
  font-size: 0.85rem;
}
.redact-bar .redact-msg { color: var(--text-dim); margin-right: 0.25rem; }
.redact-bar button {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
}
.redact-bar button.danger {
  border-color: var(--danger);
  font-weight: 600;
}
.scan-card { width: 27rem; max-height: 80vh; overflow-y: auto; }
.a11y-card { width: 32rem; }
.a11y-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.55rem; }
.a11y-list li { display: flex; gap: 0.6rem; align-items: flex-start; font-size: 0.85rem; }
.a11y-mark { width: 1.1rem; flex: none; text-align: center; font-weight: 700; }
.a11y-pass .a11y-mark { color: var(--ok); }
.a11y-fail .a11y-mark { color: var(--danger); }
.a11y-warn .a11y-mark { color: var(--warn, #c88a2b); }
.a11y-body { display: flex; flex-direction: column; gap: 0.25rem; flex: 1; min-width: 0; }
.a11y-detail { color: var(--text-dim); }
.a11y-item { display: flex; flex-direction: column; gap: 0.15rem; font-size: 0.8rem; }
.a11y-body input { font: inherit; }
.print-choice { display: flex; align-items: center; gap: 0.45rem; font-size: 0.88rem; }
.print-choice input[type="text"] { flex: 1; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.compare-card { width: 34rem; }
.compare-pages { display: flex; flex-direction: column; gap: 0.9rem; max-height: 60vh; overflow-y: auto; }
.compare-page { border-top: 1px solid var(--chrome-line); padding-top: 0.5rem; }
.compare-page-label { font-size: 0.78rem; color: var(--text-dim); margin: 0 0 0.3rem; }
.compare-text { font-size: 0.85rem; line-height: 1.5; white-space: pre-wrap; margin: 0; }
.diff-insert { background: color-mix(in srgb, #2ecc71 25%, transparent); }
.diff-delete { background: color-mix(in srgb, #e74c3c 25%, transparent); text-decoration: line-through; }
.scan-kinds { display: flex; flex-direction: column; gap: 0.3rem; }
.scan-kinds label,
.scan-results label {
  display: flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.85rem;
  cursor: pointer;
}
.scan-card input[type="checkbox"] {
  width: auto;
  padding: 0;
  margin: 0;
  accent-color: var(--accent);
}
.scan-run { align-self: flex-start; }
.net-toggle {
  display: flex;
  align-items: flex-start;
  gap: 0.7rem;
  padding: 0.55rem 0;
  border-top: 1px solid var(--chrome-line);
}
.net-copy { display: flex; flex-direction: column; gap: 0.15rem; }
.net-copy strong { font-size: 0.9rem; }
.net-copy span { font-size: 0.78rem; color: var(--text-dim); line-height: 1.35; }
.tsa-url {
  display: flex;
  flex-direction: column;
  gap: 0.15rem;
  font-size: 0.72rem;
  color: var(--text-dim);
  margin-top: 0.3rem;
}
.tsa-url input { font-size: 0.78rem; padding: 0.25rem 0.4rem; }
.net-foot { font-size: 0.75rem; color: var(--text-dim); margin: 0.3rem 0 0; }
.switch { position: relative; flex: none; width: 2.4rem; height: 1.35rem; cursor: pointer; margin-top: 0.1rem; }
.switch input { position: absolute; opacity: 0; width: 0; height: 0; }
.switch-track {
  position: absolute;
  inset: 0;
  border-radius: 999px;
  background: var(--chrome-line);
  transition: background 0.15s;
}
.switch-track::after {
  content: "";
  position: absolute;
  top: 0.15rem;
  left: 0.15rem;
  width: 1.05rem;
  height: 1.05rem;
  border-radius: 50%;
  background: #fff;
  transition: transform 0.15s;
}
.switch input:checked + .switch-track { background: var(--accent); }
.switch input:checked + .switch-track::after { transform: translateX(1.05rem); }
.switch input:focus-visible + .switch-track { outline: 2px solid var(--accent); outline-offset: 2px; }
.sign-pick {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  justify-content: flex-start;
  padding: 0.45rem 0.6rem;
  border: 1px dashed var(--chrome-line);
  border-radius: 6px;
  background: var(--chrome-raised);
  color: var(--text);
}
.sign-source {
  display: flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.85rem;
  cursor: pointer;
}
.sign-source input { accent-color: var(--accent); }
.sign-cert {
  width: 100%;
  padding: 0.45rem 0.6rem;
  border: 1px solid var(--chrome-line);
  border-radius: 6px;
  background: var(--chrome-raised);
  color: var(--text);
}
.scan-results { border-top: 1px solid var(--chrome-line); padding-top: 0.5rem; }
.scan-count { font-size: 0.8rem; color: var(--text-dim); margin: 0 0 0.4rem; }
.scan-results ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.2rem; }
.scan-kind {
  font-size: 0.68rem;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  color: var(--danger);
  min-width: 3.2rem;
}
.scan-sample { font-family: var(--mono, monospace); flex: 1; }
.scan-page { color: var(--text-dim); font-size: 0.75rem; }
.field-tint {
  position: absolute;
  background: rgba(80, 130, 240, 0.16);
  outline: 1px dashed rgba(80, 130, 240, 0.55);
  border-radius: 2px;
  cursor: text;
  pointer-events: none;
}
.field-tint.done { background: rgba(80, 200, 130, 0.12); outline-color: rgba(80, 200, 130, 0.5); }
.field-tint .checkmark {
  width: 100%;
  height: 100%;
  display: block;
  padding: 8%;
  box-sizing: border-box;
}
.field-tint .checkmark path {
  fill: none;
  stroke: #14652f;
  stroke-width: 3.5;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.field-editor {
  position: absolute;
  z-index: 6;
  font: inherit;
  background: #fff;
  color: #111;
  border: 2px solid var(--accent);
  border-radius: 2px;
  padding: 0 0.2rem;
}
.obj-outline {
  position: absolute;
  outline: 1px dashed rgba(125, 149, 242, 0.55);
  border-radius: 2px;
  pointer-events: none;
}
.obj-outline.image { outline-color: rgba(230, 181, 104, 0.6); }
.obj-editor {
  position: absolute;
  z-index: 6;
  font-family: Helvetica, Arial, sans-serif;
  background: #fff;
  color: #111;
  border: 2px solid var(--accent);
  border-radius: 2px;
  padding: 0;
  min-width: 3rem;
}
.search-hit {
  position: absolute;
  background: rgba(255, 150, 40, 0.35);
  outline: 1px solid rgba(255, 150, 40, 0.7);
  border-radius: 2px;
  pointer-events: none;
}
.search-hit.current {
  background: rgba(255, 110, 40, 0.55);
  outline: 2px solid #ff7a28;
}
.annot-selection {
  position: absolute;
  border: 2px dashed var(--accent);
  border-radius: 3px;
  pointer-events: none;
}
.annot-delete {
  position: absolute;
  top: -0.85rem;
  right: -0.85rem;
  pointer-events: auto;
  width: 1.5rem;
  height: 1.5rem;
  padding: 0;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: var(--chrome);
  color: var(--danger);
  font-size: 0.8rem;
}
.note-actions {
  display: flex;
  justify-content: flex-end;
  gap: 0.4rem;
  margin-top: 0.4rem;
}
button.active {
  border-color: var(--accent);
  color: var(--accent);
}
.page.selected { outline: 3px solid var(--accent); }
.page img {
  width: 100%;
  height: 100%;
  border-radius: 2px;
}
.pagenum {
  font-family: var(--mono);
  color: #b9bdc7;
  font-size: 1.5rem;
}
.notice {
  margin: auto;
  text-align: center;
  color: var(--text-dim);
  max-width: 26rem;
}
.notice form { display: flex; gap: 0.5rem; justify-content: center; }
.notice input {
  font: inherit;
  background: var(--chrome-raised);
  color: var(--text);
  border: 1px solid var(--chrome-line);
  border-radius: 6px;
  padding: 0.35rem 0.6rem;
}
.brand {
  font-family: var(--serif);
  font-size: 2.2rem;
  color: var(--text);
  margin-bottom: 0.25rem;
}
.brand span { color: var(--accent); }
.empty p:last-child { font-size: 0.9rem; }
.error { color: var(--danger); }
.status { color: var(--ok); }
.inline-error { margin: 0; font-size: 0.85rem; }

/* ---- redaction report ---- */
.report-ok { color: var(--ok); font-size: 0.85rem; margin: 0.35rem 0 0; }
.report-warn { color: var(--warn, #c88a2b); font-size: 0.85rem; margin: 0.35rem 0 0; }
.report-bad { color: var(--danger); font-size: 0.85rem; font-weight: 600; margin: 0.35rem 0 0; }
.report-list {
  list-style: none;
  margin: 0.25rem 0 0;
  padding: 0.3rem 0 0.1rem 0.6rem;
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
  font-size: 0.85rem;
}
.report-list li { display: flex; align-items: center; gap: 0.45rem; }
.report-checklist {
  border-top: 1px solid var(--chrome-line);
  margin-top: 0.6rem;
  padding-top: 0.5rem;
  font-size: 0.82rem;
  color: var(--text-dim);
}
.report-checklist p { margin: 0 0 0.3rem; color: var(--text); }
.report-checklist ul { margin: 0; padding-left: 1.1rem; display: flex; flex-direction: column; gap: 0.25rem; }
</style>
