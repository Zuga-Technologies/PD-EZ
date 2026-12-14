//! Accessibility check and repair for the open document.
//!
//! Covers the machine-checkable basics a screen reader depends on (tags,
//! language, title, tab order, form field descriptions, figure alt text,
//! embedded fonts). This is a PARTIAL check: passing it does not make a file
//! conform to PDF/UA (ISO 14289-1). Reading order, heading structure and
//! whether alt text is meaningful still need a person. The UI says so, and
//! nothing here writes a conformance claim (no pdfuaid in XMP) into the file.
//!
//! Works on plain (decrypted) bytes via lopdf, so it needs no PDFium and is
//! unit-tested on documents built in the test itself.

use std::collections::{BTreeMap, HashMap, HashSet};

use lopdf::{decode_text_string, text_string, Dictionary, Document, Object, ObjectId};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    Warn,
}

#[derive(Serialize, Clone, Debug)]
pub struct Check {
    pub id: &'static str,
    pub label: String,
    pub status: Status,
    pub detail: String,
    /// True when PD-EZ can repair it from the Accessibility panel.
    pub fixable: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct FieldNeed {
    /// Fully qualified field name (parent.child).
    pub name: String,
    /// 1-based page number when the widget names its page.
    pub page: Option<u32>,
}

#[derive(Serialize, Clone, Debug)]
pub struct FigureNeed {
    pub obj: u32,
    pub gen: u16,
    pub page: Option<u32>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Report {
    pub checks: Vec<Check>,
    pub lang: Option<String>,
    pub title: Option<String>,
    pub fields_missing_description: Vec<FieldNeed>,
    pub figures_missing_alt: Vec<FigureNeed>,
    /// A signed file can't be repaired without breaking its signature.
    pub signed: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct FieldText {
    pub name: String,
    pub text: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct FigureText {
    pub obj: u32,
    pub gen: u16,
    pub text: String,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Fixes {
    pub lang: Option<String>,
    pub title: Option<String>,
    pub display_title: bool,
    pub tab_order: bool,
    pub field_descriptions: Vec<FieldText>,
    pub figure_alts: Vec<FigureText>,
}

// ---- small lopdf helpers ----

fn deref<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Object> {
    doc.dereference(obj).ok().map(|(_, o)| o)
}

fn dict_at<'a>(doc: &'a Document, d: &'a Dictionary, key: &[u8]) -> Option<&'a Dictionary> {
    deref(doc, d.get(key).ok()?)?.as_dict().ok()
}

fn text_at(doc: &Document, d: &Dictionary, key: &[u8]) -> Option<String> {
    let o = deref(doc, d.get(key).ok()?)?;
    let s = decode_text_string(o).ok()?;
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn bool_at(doc: &Document, d: &Dictionary, key: &[u8]) -> bool {
    d.get(key).ok().and_then(|o| deref(doc, o)).and_then(|o| o.as_bool().ok()).unwrap_or(false)
}

fn name_at<'a>(doc: &'a Document, d: &'a Dictionary, key: &[u8]) -> Option<&'a [u8]> {
    deref(doc, d.get(key).ok()?)?.as_name().ok()
}

fn array_at<'a>(doc: &'a Document, d: &'a Dictionary, key: &[u8]) -> Option<&'a Vec<Object>> {
    deref(doc, d.get(key).ok()?)?.as_array().ok()
}

fn catalog_id(doc: &Document) -> Result<ObjectId, String> {
    doc.trailer
        .get(b"Root")
        .and_then(|o| o.as_reference())
        .map_err(|_| "This PDF has no document catalog".to_string())
}

fn page_numbers(doc: &Document) -> HashMap<ObjectId, u32> {
    doc.get_pages().into_iter().map(|(n, id)| (id, n)).collect()
}

/// Walk the AcroForm field tree. Yields (terminal field id, full name, page).
fn terminal_fields(doc: &Document) -> Vec<(ObjectId, String, Option<u32>)> {
    let mut out = Vec::new();
    let Ok(catalog) = doc.catalog() else { return out };
    let Some(form) = dict_at(doc, catalog, b"AcroForm") else { return out };
    let Some(roots) = array_at(doc, form, b"Fields") else { return out };
    let pages = page_numbers(doc);
    let mut seen = HashSet::new();
    let mut stack: Vec<(ObjectId, String)> = roots
        .iter()
        .filter_map(|o| o.as_reference().ok())
        .map(|id| (id, String::new()))
        .collect();
    while let Some((id, prefix)) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Ok(d) = doc.get_dictionary(id) else { continue };
        let name = match text_at(doc, d, b"T") {
            Some(t) if prefix.is_empty() => t,
            Some(t) => format!("{prefix}.{t}"),
            None => prefix.clone(),
        };
        // Kids that carry their own /T are child fields; kids without are widgets.
        let child_fields: Vec<ObjectId> = array_at(doc, d, b"Kids")
            .map(|kids| {
                kids.iter()
                    .filter_map(|k| k.as_reference().ok())
                    .filter(|k| doc.get_dictionary(*k).map(|kd| kd.has(b"T")).unwrap_or(false))
                    .collect()
            })
            .unwrap_or_default();
        if child_fields.is_empty() {
            let page = widget_page(doc, d, &pages);
            out.push((id, name, page));
        } else {
            for k in child_fields {
                stack.push((k, name.clone()));
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

fn widget_page(doc: &Document, field: &Dictionary, pages: &HashMap<ObjectId, u32>) -> Option<u32> {
    let direct = field.get(b"P").ok().and_then(|p| p.as_reference().ok());
    let via_kid = || {
        array_at(doc, field, b"Kids")?
            .iter()
            .filter_map(|k| k.as_reference().ok())
            .filter_map(|k| doc.get_dictionary(k).ok())
            .find_map(|kd| kd.get(b"P").ok().and_then(|p| p.as_reference().ok()))
    };
    direct.or_else(via_kid).and_then(|p| pages.get(&p).copied())
}

fn is_signed(doc: &Document) -> bool {
    let Ok(catalog) = doc.catalog() else { return false };
    let Some(form) = dict_at(doc, catalog, b"AcroForm") else { return false };
    let flags = form.get(b"SigFlags").ok().and_then(|o| deref(doc, o)).and_then(|o| o.as_i64().ok());
    if flags.map(|f| f & 1 != 0).unwrap_or(false) {
        return true;
    }
    terminal_fields(doc).iter().any(|(id, _, _)| {
        doc.get_dictionary(*id)
            .map(|d| name_at(doc, d, b"FT") == Some(b"Sig") && d.has(b"V"))
            .unwrap_or(false)
    })
}

fn has_struct_tree(doc: &Document) -> bool {
    doc.catalog().map(|c| c.has(b"StructTreeRoot")).unwrap_or(false)
}

/// Structure elements of type Figure with neither /Alt nor /ActualText.
fn figures_missing_alt(doc: &Document) -> Vec<FigureNeed> {
    let pages = page_numbers(doc);
    let mut out = Vec::new();
    for (id, obj) in &doc.objects {
        let Ok(d) = obj.as_dict() else { continue };
        if name_at(doc, d, b"S") != Some(b"Figure") || !d.has(b"P") {
            continue;
        }
        if text_at(doc, d, b"Alt").is_some() || text_at(doc, d, b"ActualText").is_some() {
            continue;
        }
        let page = d.get(b"Pg").ok().and_then(|p| p.as_reference().ok()).and_then(|p| pages.get(&p).copied());
        out.push(FigureNeed { obj: id.0, gen: id.1, page });
    }
    out
}

/// Base font names of fonts whose glyph program is not embedded.
fn unembedded_fonts(doc: &Document) -> Vec<String> {
    let mut names = BTreeMap::new();
    for obj in doc.objects.values() {
        let Ok(d) = obj.as_dict() else { continue };
        if name_at(doc, d, b"Type") != Some(b"Font") {
            continue;
        }
        let sub = name_at(doc, d, b"Subtype").unwrap_or(b"");
        // Type3 glyphs are content streams (always "embedded"); Type0 is checked
        // through its descendant, which also appears in doc.objects.
        if sub == b"Type3" || sub == b"Type0" {
            continue;
        }
        let embedded = dict_at(doc, d, b"FontDescriptor")
            .map(|fd| fd.has(b"FontFile") || fd.has(b"FontFile2") || fd.has(b"FontFile3"))
            .unwrap_or(false);
        if !embedded {
            let base = name_at(doc, d, b"BaseFont").map(|n| String::from_utf8_lossy(n).into_owned());
            names.insert(base.unwrap_or_else(|| "(unnamed font)".into()), ());
        }
    }
    names.into_keys().collect()
}

fn document_title(doc: &Document) -> Option<String> {
    let info_title = doc
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|o| deref(doc, o))
        .and_then(|o| o.as_dict().ok())
        .and_then(|d| text_at(doc, d, b"Title"));
    if info_title.is_some() {
        return info_title;
    }
    // XMP dc:title, read as text (no XML parser needed for a presence check).
    let catalog = doc.catalog().ok()?;
    let stream = deref(doc, catalog.get(b"Metadata").ok()?)?.as_stream().ok()?;
    let raw = stream.decompressed_content().unwrap_or_else(|_| stream.content.clone());
    let xmp = String::from_utf8_lossy(&raw);
    let start = xmp.find("<dc:title")?;
    let body = &xmp[start..];
    let li = body.find("<rdf:li")?;
    let open_end = body[li..].find('>')? + li + 1;
    let close = body[open_end..].find("</rdf:li>")? + open_end;
    let t = body[open_end..close].trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn pages_missing_tab_order(doc: &Document) -> (usize, usize) {
    let mut with_annots = 0;
    let mut missing = 0;
    for id in doc.get_pages().values() {
        let Ok(p) = doc.get_dictionary(*id) else { continue };
        let has_annots = array_at(doc, p, b"Annots").map(|a| !a.is_empty()).unwrap_or(false);
        if !has_annots {
            continue;
        }
        with_annots += 1;
        if name_at(doc, p, b"Tabs") != Some(b"S") {
            missing += 1;
        }
    }
    (with_annots, missing)
}

fn check(id: &'static str, label: &str, status: Status, detail: String, fixable: bool) -> Check {
    Check { id, label: label.to_string(), status, detail, fixable }
}

/// Run every check on plain PDF bytes.
pub fn check_bytes(bytes: &[u8]) -> Result<Report, String> {
    let doc = Document::load_mem(bytes).map_err(|e| format!("Could not read the PDF structure: {e}"))?;
    let catalog = doc.catalog().map_err(|_| "This PDF has no document catalog".to_string())?;
    let mut checks = Vec::new();

    let marked = dict_at(&doc, catalog, b"MarkInfo").map(|m| bool_at(&doc, m, b"Marked")).unwrap_or(false);
    let tagged = marked && has_struct_tree(&doc);
    checks.push(check(
        "tagged",
        "Tagged structure",
        if tagged { Status::Pass } else { Status::Fail },
        if tagged {
            "The file has a tag tree, so screen readers get its structure.".into()
        } else {
            "No tag tree. Screen readers will guess the reading order. Re-export the file from \
             its source app with tags (accessibility) turned on; PD-EZ can't build tags yet."
                .into()
        },
        false,
    ));

    let lang = text_at(&doc, catalog, b"Lang");
    checks.push(check(
        "lang",
        "Document language",
        if lang.is_some() { Status::Pass } else { Status::Fail },
        match &lang {
            Some(l) => format!("Set to {l}."),
            None => "Not set, so a screen reader may read it in the wrong voice.".into(),
        },
        true,
    ));

    let title = document_title(&doc);
    checks.push(check(
        "title",
        "Document title",
        if title.is_some() { Status::Pass } else { Status::Fail },
        match &title {
            Some(t) => format!("\u{201c}{t}\u{201d}"),
            None => "No title; readers announce the file name instead.".into(),
        },
        true,
    ));

    let display = dict_at(&doc, catalog, b"ViewerPreferences")
        .map(|v| bool_at(&doc, v, b"DisplayDocTitle"))
        .unwrap_or(false);
    checks.push(check(
        "display_title",
        "Show title in the window",
        if display { Status::Pass } else { Status::Fail },
        if display {
            "Viewers show the title, not the file name.".into()
        } else {
            "Viewers will show the file name instead of the title.".into()
        },
        true,
    ));

    let (with_annots, missing_tabs) = pages_missing_tab_order(&doc);
    checks.push(check(
        "tab_order",
        "Tab order follows structure",
        if missing_tabs == 0 { Status::Pass } else { Status::Fail },
        if with_annots == 0 {
            "No links or fields, nothing to tab through.".into()
        } else if missing_tabs == 0 {
            format!("All {with_annots} pages with links or fields are set.")
        } else {
            format!("{missing_tabs} of {with_annots} pages with links or fields are not set.")
        },
        true,
    ));

    let fields = terminal_fields(&doc);
    let fields_missing: Vec<FieldNeed> = fields
        .iter()
        .filter(|(id, _, _)| doc.get_dictionary(*id).map(|d| text_at(&doc, d, b"TU").is_none()).unwrap_or(true))
        .map(|(_, name, page)| FieldNeed { name: name.clone(), page: *page })
        .collect();
    checks.push(check(
        "fields",
        "Form field descriptions",
        if fields_missing.is_empty() { Status::Pass } else { Status::Fail },
        if fields.is_empty() {
            "No form fields.".into()
        } else if fields_missing.is_empty() {
            format!("All {} fields have a description.", fields.len())
        } else {
            format!("{} of {} fields have no description to read aloud.", fields_missing.len(), fields.len())
        },
        true,
    ));

    let figures = if tagged { figures_missing_alt(&doc) } else { Vec::new() };
    checks.push(check(
        "figures",
        "Alt text on figures",
        if !tagged {
            Status::Warn
        } else if figures.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        if !tagged {
            "Can't check without tags.".into()
        } else if figures.is_empty() {
            "Every tagged figure has alt text.".into()
        } else {
            format!("{} figures have no alt text.", figures.len())
        },
        tagged,
    ));

    let fonts = unembedded_fonts(&doc);
    checks.push(check(
        "fonts",
        "Fonts embedded",
        if fonts.is_empty() { Status::Pass } else { Status::Fail },
        if fonts.is_empty() {
            "All fonts are embedded.".into()
        } else {
            format!("Not embedded: {}. Re-export from the source app with fonts embedded.", fonts.join(", "))
        },
        false,
    ));

    Ok(Report {
        checks,
        lang,
        title,
        fields_missing_description: fields_missing,
        figures_missing_alt: figures,
        signed: is_signed(&doc),
    })
}

/// Apply the requested repairs and return the new bytes.
pub fn apply_fixes(bytes: &[u8], fixes: &Fixes) -> Result<Vec<u8>, String> {
    let mut doc = Document::load_mem(bytes).map_err(|e| format!("Could not read the PDF structure: {e}"))?;
    if is_signed(&doc) {
        return Err("This file is signed. Changing it would break the signature, so fix accessibility \
                    before signing."
            .into());
    }
    let root = catalog_id(&doc)?;

    if let Some(lang) = fixes.lang.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        doc.get_dictionary_mut(root).map_err(|e| e.to_string())?.set("Lang", text_string(lang));
    }

    if let Some(title) = fixes.title.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        let info_ref = doc.trailer.get(b"Info").ok().and_then(|o| o.as_reference().ok());
        match info_ref {
            Some(id) if doc.get_dictionary(id).is_ok() => {
                doc.get_dictionary_mut(id).map_err(|e| e.to_string())?.set("Title", text_string(title));
            }
            _ => {
                let mut info = match doc.trailer.get(b"Info").ok().and_then(|o| o.as_dict().ok()) {
                    Some(inline) => inline.clone(),
                    None => Dictionary::new(),
                };
                info.set("Title", text_string(title));
                let id = doc.add_object(info);
                doc.trailer.set("Info", Object::Reference(id));
            }
        }
    }

    if fixes.display_title {
        let vp_ref = doc.get_dictionary(root).ok().and_then(|c| c.get(b"ViewerPreferences").ok()).and_then(|o| o.as_reference().ok());
        match vp_ref {
            Some(id) => doc.get_dictionary_mut(id).map_err(|e| e.to_string())?.set("DisplayDocTitle", true),
            None => {
                let catalog = doc.get_dictionary_mut(root).map_err(|e| e.to_string())?;
                let mut vp = catalog
                    .get(b"ViewerPreferences")
                    .ok()
                    .and_then(|o| o.as_dict().ok())
                    .cloned()
                    .unwrap_or_default();
                vp.set("DisplayDocTitle", true);
                catalog.set("ViewerPreferences", vp);
            }
        }
    }

    if fixes.tab_order {
        let page_ids: Vec<ObjectId> = doc.get_pages().into_values().collect();
        for id in page_ids {
            let has_annots = doc
                .get_dictionary(id)
                .ok()
                .and_then(|p| array_at(&doc, p, b"Annots"))
                .map(|a| !a.is_empty())
                .unwrap_or(false);
            if has_annots {
                doc.get_dictionary_mut(id).map_err(|e| e.to_string())?.set("Tabs", Object::Name(b"S".to_vec()));
            }
        }
    }

    if !fixes.field_descriptions.is_empty() {
        let by_name: HashMap<String, ObjectId> =
            terminal_fields(&doc).into_iter().map(|(id, name, _)| (name, id)).collect();
        for f in &fixes.field_descriptions {
            let text = f.text.trim();
            if text.is_empty() {
                continue;
            }
            let id = by_name.get(&f.name).ok_or_else(|| format!("No form field named {}", f.name))?;
            doc.get_dictionary_mut(*id).map_err(|e| e.to_string())?.set("TU", text_string(text));
        }
    }

    for fig in &fixes.figure_alts {
        let text = fig.text.trim();
        if text.is_empty() {
            continue;
        }
        let id = (fig.obj, fig.gen);
        let is_figure = doc.get_dictionary(id).map(|d| name_at(&doc, d, b"S") == Some(b"Figure")).unwrap_or(false);
        if !is_figure {
            return Err(format!("Object {} {} is not a tagged figure", fig.obj, fig.gen));
        }
        doc.get_dictionary_mut(id).map_err(|e| e.to_string())?.set("Alt", text_string(text));
    }

    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|e| format!("Could not write the repaired PDF: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Stream};

    /// One page, one unembedded Helvetica, one text field without /TU, a link
    /// annotation, no tags, no language, no title.
    fn bare_pdf() -> Vec<u8> {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        });
        let content = Stream::new(dictionary! {}, b"BT /F1 12 Tf 72 720 Td (Hello) Tj ET".to_vec());
        let content_id = doc.add_object(content);
        let page_id = doc.new_object_id();
        let field_id = doc.add_object(dictionary! {
            "Type" => "Annot", "Subtype" => "Widget", "FT" => "Tx",
            "T" => Object::string_literal("name"),
            "Rect" => vec![72.into(), 600.into(), 300.into(), 620.into()],
            "P" => Object::Reference(page_id),
        });
        let link_id = doc.add_object(dictionary! {
            "Type" => "Annot", "Subtype" => "Link",
            "Rect" => vec![72.into(), 500.into(), 200.into(), 520.into()],
        });
        doc.objects.insert(
            page_id,
            Object::Dictionary(dictionary! {
                "Type" => "Page", "Parent" => pages_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
                "Contents" => content_id,
                "Annots" => vec![field_id.into(), link_id.into()],
            }),
        );
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! { "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1 }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog", "Pages" => pages_id,
            "AcroForm" => dictionary! { "Fields" => vec![field_id.into()] },
        });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    /// Same idea, tagged, with one Figure struct element lacking /Alt.
    fn tagged_pdf() -> Vec<u8> {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let page_id = doc.new_object_id();
        let tree_id = doc.new_object_id();
        let fig_id = doc.add_object(dictionary! {
            "Type" => "StructElem", "S" => "Figure", "P" => tree_id, "Pg" => page_id,
        });
        doc.objects.insert(
            tree_id,
            Object::Dictionary(dictionary! { "Type" => "StructTreeRoot", "K" => vec![fig_id.into()] }),
        );
        doc.objects.insert(
            page_id,
            Object::Dictionary(dictionary! {
                "Type" => "Page", "Parent" => pages_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            }),
        );
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! { "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1 }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog", "Pages" => pages_id,
            "MarkInfo" => dictionary! { "Marked" => true },
            "StructTreeRoot" => tree_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    fn status(r: &Report, id: &str) -> Status {
        r.checks.iter().find(|c| c.id == id).unwrap().status
    }

    #[test]
    fn bare_file_fails_the_basics() {
        let r = check_bytes(&bare_pdf()).unwrap();
        for id in ["tagged", "lang", "title", "display_title", "tab_order", "fields", "fonts"] {
            assert_eq!(status(&r, id), Status::Fail, "{id} should fail");
        }
        assert_eq!(status(&r, "figures"), Status::Warn);
        assert_eq!(r.fields_missing_description.len(), 1);
        assert_eq!(r.fields_missing_description[0].name, "name");
        assert_eq!(r.fields_missing_description[0].page, Some(1));
        assert!(!r.signed);
    }

    #[test]
    fn fixes_make_the_fixable_checks_pass() {
        let fixes = Fixes {
            lang: Some("en-US".into()),
            title: Some("Intake form — 2026".into()),
            display_title: true,
            tab_order: true,
            field_descriptions: vec![FieldText { name: "name".into(), text: "Your full name".into() }],
            figure_alts: vec![],
        };
        let fixed = apply_fixes(&bare_pdf(), &fixes).unwrap();
        let r = check_bytes(&fixed).unwrap();
        for id in ["lang", "title", "display_title", "tab_order", "fields"] {
            assert_eq!(status(&r, id), Status::Pass, "{id} should pass after fixing");
        }
        // Not fixable here: still reported honestly.
        assert_eq!(status(&r, "tagged"), Status::Fail);
        assert_eq!(status(&r, "fonts"), Status::Fail);
        assert_eq!(r.lang.as_deref(), Some("en-US"));
        assert_eq!(r.title.as_deref(), Some("Intake form — 2026"));
    }

    #[test]
    fn tagged_figure_without_alt_is_found_and_fixed() {
        let bytes = tagged_pdf();
        let r = check_bytes(&bytes).unwrap();
        assert_eq!(status(&r, "tagged"), Status::Pass);
        assert_eq!(status(&r, "figures"), Status::Fail);
        assert_eq!(r.figures_missing_alt.len(), 1);
        let f = &r.figures_missing_alt[0];
        assert_eq!(f.page, Some(1));
        let fixes = Fixes {
            figure_alts: vec![FigureText { obj: f.obj, gen: f.gen, text: "Bar chart of 2026 sales".into() }],
            ..Default::default()
        };
        let r2 = check_bytes(&apply_fixes(&bytes, &fixes).unwrap()).unwrap();
        assert_eq!(status(&r2, "figures"), Status::Pass);
    }

    #[test]
    fn alt_on_a_non_figure_is_refused() {
        let fixes = Fixes {
            figure_alts: vec![FigureText { obj: 1, gen: 0, text: "x".into() }],
            ..Default::default()
        };
        assert!(apply_fixes(&bare_pdf(), &fixes).is_err());
    }

    #[test]
    fn signed_file_is_never_rewritten() {
        let mut doc = Document::load_mem(&bare_pdf()).unwrap();
        let root = catalog_id(&doc).unwrap();
        let form = doc.get_dictionary_mut(root).unwrap().get_mut(b"AcroForm").unwrap().as_dict_mut().unwrap();
        form.set("SigFlags", 3);
        let mut signed = Vec::new();
        doc.save_to(&mut signed).unwrap();
        assert!(check_bytes(&signed).unwrap().signed);
        let err = apply_fixes(&signed, &Fixes { lang: Some("en".into()), ..Default::default() }).unwrap_err();
        assert!(err.contains("signed"));
    }

    #[test]
    fn unknown_field_name_is_an_error_not_a_silent_skip() {
        let fixes = Fixes {
            field_descriptions: vec![FieldText { name: "nope".into(), text: "x".into() }],
            ..Default::default()
        };
        assert!(apply_fixes(&bare_pdf(), &fixes).unwrap_err().contains("nope"));
    }
}
