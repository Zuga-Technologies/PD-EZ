import { invoke } from "@tauri-apps/api/core";

export interface PageDims {
  width: number; // PDF points (1/72 in)
  height: number;
}

export interface DocInfo {
  id: number;
  page_count: number;
  pages: PageDims[];
  title: string | null;
  path: string;
  has_password: boolean;
}

export type A11yStatus = "pass" | "fail" | "warn";

export interface A11yCheck {
  id: string;
  label: string;
  status: A11yStatus;
  detail: string;
  fixable: boolean;
}

export interface A11yReport {
  checks: A11yCheck[];
  lang: string | null;
  title: string | null;
  fields_missing_description: { name: string; page: number | null }[];
  figures_missing_alt: { obj: number; gen: number; page: number | null }[];
  signed: boolean;
}

export interface A11yFixes {
  lang?: string;
  title?: string;
  display_title: boolean;
  tab_order: boolean;
  field_descriptions: { name: string; text: string }[];
  figure_alts: { obj: number; gen: number; text: string }[];
}

export interface RenderedPage {
  index: number;
  width_px: number;
  height_px: number;
  data_url: string;
}

export interface ObjInfo {
  page: number;
  index: number;
  kind: string;
  text: string;
  font_size: number;
  left: number;
  bottom: number;
  right: number;
  top: number;
}

export interface FieldInfo {
  page: number;
  index: number;
  kind: string;
  name: string;
  value: string;
  checked: boolean;
  left: number;
  bottom: number;
  right: number;
  top: number;
}

export interface SearchHit {
  hit: number;
  page: number;
  left: number;
  bottom: number;
  right: number;
  top: number;
}

export interface AnnotInfo {
  page: number;
  index: number;
  kind: string;
  left: number;
  bottom: number;
  right: number;
  top: number;
  contents: string | null;
}

export interface Rgba {
  r: number;
  g: number;
  b: number;
  a: number;
}

export interface RedactMatch {
  page: number;
  kind: string; // "SSN" | "Email" | "Card" | "Phone"
  sample: string; // masked
  left: number;
  bottom: number;
  right: number;
  top: number;
}

export interface RedactRect {
  left: number;
  bottom: number;
  right: number;
  top: number;
}

export interface RedactOutcome {
  objects: ObjInfo[];
  removed_text: number;
  removed_images: number;
  removed_other: number;
  removed_notes: number;
  removed_links: number;
  removed_fields: number;
  /** Texts for screen readers taken off the page. */
  removed_descriptions: number;
}

export interface VerifyRegion extends RedactRect {
  page: number;
}

export interface LeftoverText {
  page: number;
  sample: string; // masked
}

export interface RedactVerification {
  regions_checked: number;
  leftover: LeftoverText[];
  /** Notes, links or form fields still touching a redacted area. */
  leftover_annotations: { page: number; kind: string }[];
  /** Removed pictures and other hidden copies the file still holds. */
  still_stored: number;
  remaining_matches: RedactMatch[];
  /** What the checks could not look at; anything here means "not verified". */
  unchecked: {
    pages: number[];
    unplaced_chars: number;
    unplaced_matches: number;
    unplaced_objects: number;
    unplaced_annotations: number;
    descriptions: number;
    /** Pages whose drawing instructions could not be read. */
    unreadable_pages: number[];
    /** Pages still showing something a redaction removed elsewhere. */
    still_shown: number[];
    /** Why the file's contents could not be checked at all, or null. */
    file_error: string | null;
  };
}

export interface DiffSegment {
  op: "insert" | "delete";
  text: string;
}

export interface PageDiff {
  page: number;
  changed: boolean;
  segments: DiffSegment[];
}

export interface Settings {
  allow_trusted_timestamp: boolean;
  tsa_url: string;
}

export interface StoreCert {
  thumbprint: string;
  subject: string;
  issuer: string;
  not_after: string;
  algorithm: string;
  provider: string;
  tpm_backed: boolean;
  rsa: boolean;
}

export interface LicenseStatus {
  licensed: boolean;
  email: string | null;
  dev_build: boolean;
  reason: string | null;
}

export const api = {
  openDocument: (path: string, password?: string) =>
    invoke<DocInfo>("open_document", { path, password: password ?? null }),
  closeDocument: (id: number) => invoke<void>("close_document", { id }),
  renderPage: (id: number, index: number, targetWidth: number, jpeg: boolean) =>
    invoke<RenderedPage>("render_page", { id, index, targetWidth, jpeg }),
  getPageText: (id: number, index: number) =>
    invoke<string>("get_page_text", { id, index }),
  rotatePages: (id: number, indices: number[], quarterTurns: number) =>
    invoke<DocInfo>("rotate_pages", { id, indices, quarterTurns }),
  deletePages: (id: number, indices: number[]) =>
    invoke<DocInfo>("delete_pages", { id, indices }),
  reorderPages: (id: number, order: number[]) =>
    invoke<DocInfo>("reorder_pages", { id, order }),
  /** Fails with SIGNATURE_WILL_END unless `endSignature`, when saving would end a signature. */
  saveDocument: (id: number, path: string | null, endSignature: boolean) =>
    invoke<DocInfo>("save_document", { id, path, endSignature }),
  mergeAppend: (id: number, paths: string[]) =>
    invoke<DocInfo>("merge_append", { id, paths }),
  ocrDocument: (id: number, dpi: number) => invoke<DocInfo>("ocr_document", { id, dpi }),
  exportPages: (id: number, dir: string, jpeg: boolean, dpi: number) =>
    invoke<number>("export_pages", { id, dir, jpeg, dpi }),
  exportText: (id: number, path: string) => invoke<number>("export_text", { id, path }),
  imagesToPdf: (paths: string[], out: string) =>
    invoke<void>("images_to_pdf", { paths, out }),
  addWatermark: (id: number, text: string, size: number, opacity: number, diagonal: boolean) =>
    invoke<DocInfo>("add_watermark", { id, text, size, opacity, diagonal }),
  addHeaderFooter: (id: number, top: boolean, align: number, template: string) =>
    invoke<DocInfo>("add_header_footer", { id, top, align, template }),
  setDocumentPassword: (id: number, password: string | null) =>
    invoke<DocInfo>("set_document_password", { id, password }),
  listPageObjects: (id: number, page: number) =>
    invoke<ObjInfo[]>("list_page_objects", { id, page }),
  setTextObject: (id: number, page: number, index: number, text: string) =>
    invoke<ObjInfo[]>("set_text_object", { id, page, index, text }),
  deletePageObject: (id: number, page: number, index: number) =>
    invoke<ObjInfo[]>("delete_page_object", { id, page, index }),
  listFormFields: (id: number, page: number) =>
    invoke<FieldInfo[]>("list_form_fields", { id, page }),
  setFormField: (id: number, page: number, index: number, value: string) =>
    invoke<FieldInfo[]>("set_form_field", { id, page, index, value }),
  searchDocument: (id: number, query: string, matchCase: boolean) =>
    invoke<SearchHit[]>("search_document", { id, query, matchCase }),
  compressDocument: (id: number) =>
    invoke<{ info: DocInfo; bytes_before: number; bytes_after: number }>("compress_document", {
      id,
    }),
  checkAccessibility: (id: number) => invoke<A11yReport>("check_accessibility", { id }),
  fixAccessibility: (id: number, fixes: A11yFixes) =>
    invoke<{ info: DocInfo; report: A11yReport }>("fix_accessibility", { id, fixes }),
  listAnnotations: (id: number, page: number) =>
    invoke<AnnotInfo[]>("list_annotations", { id, page }),
  addHighlight: (
    id: number,
    page: number,
    rect: { left: number; bottom: number; right: number; top: number },
    color: Rgba,
  ) => invoke<AnnotInfo[]>("add_highlight", { id, page, ...rect, color }),
  addNote: (id: number, page: number, x: number, y: number, contents: string) =>
    invoke<AnnotInfo[]>("add_note", { id, page, x, y, contents }),
  addInk: (id: number, page: number, strokes: [number, number][][], color: Rgba, width: number) =>
    invoke<AnnotInfo[]>("add_ink", { id, page, strokes, color, width }),
  deleteAnnotation: (id: number, page: number, index: number) =>
    invoke<AnnotInfo[]>("delete_annotation", { id, page, index }),
  findPatterns: (id: number, kinds: string[]) =>
    invoke<RedactMatch[]>("find_patterns", { id, kinds }),
  redactRegions: (id: number, page: number, rects: RedactRect[]) =>
    invoke<RedactOutcome>("redact_regions", { id, page, rects }),
  verifyRedactions: (id: number, regions: VerifyRegion[], kinds: string[]) =>
    invoke<RedactVerification>("verify_redactions", { id, regions, kinds }),
  signDocument: (
    id: number,
    pfxPath: string,
    password: string,
    reason: string,
    name: string,
    location: string,
    out: string,
  ) =>
    invoke<DocInfo>("sign_document", { id, pfxPath, password, reason, name, location, out }),
  listWindowsCerts: () => invoke<StoreCert[]>("list_windows_certs"),
  signDocumentStore: (
    id: number,
    thumbprint: string,
    reason: string,
    name: string,
    location: string,
    out: string,
  ) =>
    invoke<DocInfo>("sign_document_store", { id, thumbprint, reason, name, location, out }),
  addTrustedTimestamp: (id: number) => invoke<DocInfo>("add_trusted_timestamp", { id }),
  compareDocuments: (id: number, otherPath: string) =>
    invoke<PageDiff[]>("compare_documents", { id, otherPath }),
  getSettings: () => invoke<Settings>("get_settings"),
  setSettings: (settings: Settings) => invoke<Settings>("set_settings", { settings }),
  getLaunchFile: () => invoke<string | null>("get_launch_file"),
  readTextFile: (path: string) => invoke<string>("read_text_file", { path }),
  writeTextFile: (path: string, contents: string) =>
    invoke<void>("write_text_file", { path, contents }),
  readFileBase64: (path: string) => invoke<string>("read_file_base64", { path }),
  checkLicense: () => invoke<LicenseStatus>("check_license"),
  activateLicenseFile: (leasePath: string) =>
    invoke<LicenseStatus>("activate_license_file", { leasePath }),
};
