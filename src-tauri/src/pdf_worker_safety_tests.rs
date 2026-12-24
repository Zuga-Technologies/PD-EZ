//! Data-loss and privacy regressions: what a redaction leaves in the FILE, not
//! just on the screen, and what a failed operation leaves of the user's work.

use super::tests::{test_pdfium, ENGINE_LOCK};
use super::*;
use lopdf::{dictionary, Document, Object, ObjectId, Stream, StringFormat};

fn lock() -> std::sync::MutexGuard<'static, ()> {
    ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn text(s: &str) -> Object {
    Object::String(s.as_bytes().to_vec(), StringFormat::Literal)
}

fn utf16(s: &str) -> Object {
    let mut b = vec![0xFE, 0xFF];
    b.extend(s.encode_utf16().flat_map(|u| u.to_be_bytes()));
    Object::String(b, StringFormat::Hexadecimal)
}

fn rect(l: i64, b: i64, r: i64, t: i64) -> Object {
    vec![l.into(), b.into(), r.into(), t.into()].into()
}

fn holds(haystack: &[u8], word: &str) -> bool {
    let wide: Vec<u8> = word.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
    let has = |n: &[u8]| haystack.windows(n.len()).any(|w| w == n);
    has(word.as_bytes()) || has(&wide)
}

/// Is `word` anywhere in the file: raw bytes, every string of every object
/// (referenced or not), and every stream after decompression?
fn file_holds(bytes: &[u8], word: &str) -> bool {
    fn in_object(o: &Object, word: &str) -> bool {
        match o {
            Object::String(s, _) | Object::Name(s) => holds(s, word),
            Object::Array(a) => a.iter().any(|o| in_object(o, word)),
            Object::Dictionary(d) => d.iter().any(|(k, v)| holds(k, word) || in_object(v, word)),
            Object::Stream(s) => {
                s.dict.iter().any(|(_, v)| in_object(v, word))
                    || holds(&s.content, word)
                    || s.decompressed_content().map(|c| holds(&c, word)).unwrap_or(false)
            }
            _ => false,
        }
    }
    holds(bytes, word)
        || Document::load_mem(bytes)
            .expect("output must parse")
            .objects
            .values()
            .any(|o| in_object(o, word))
}

struct Fixture {
    doc: Document,
    pages_id: ObjectId,
    page_ids: Vec<ObjectId>,
    catalog_id: ObjectId,
}

/// `contents`: one content stream per page, all with /F1 = Helvetica.
fn fixture(contents: &[&str]) -> Fixture {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let mut page_ids = Vec::new();
    for c in contents {
        let content = doc.add_object(Stream::new(dictionary! {}, c.as_bytes().to_vec()));
        page_ids.push(doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => rect(0, 0, 612, 792),
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
            "Contents" => content,
        }));
    }
    let kids: Vec<Object> = page_ids.iter().map(|&i| i.into()).collect();
    let count = kids.len() as i64;
    doc.objects.insert(
        pages_id,
        dictionary! { "Type" => "Pages", "Kids" => kids, "Count" => count }.into(),
    );
    let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
    doc.trailer.set("Root", catalog_id);
    Fixture { doc, pages_id, page_ids, catalog_id }
}

fn page_line(x: i32, y: i32, s: &str) -> String {
    format!("BT /F1 18 Tf {x} {y} Td ({s}) Tj ET\n")
}

fn write_temp(mut doc: Document, name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("pdez-safety-{name}.pdf"));
    doc.save(&path).unwrap();
    path
}

fn redact(
    pdfium: &'static Pdfium,
    docs: &mut HashMap<u32, OpenDoc>,
    id: u32,
    page: u16,
    r: RedactRect,
) -> RedactOutcome {
    redact_regions(pdfium, docs, id, page, &[r], find_qpdf(None).as_deref()).unwrap()
}

const BOX: RedactRect = RedactRect { left: 90.0, bottom: 390.0, right: 310.0, top: 610.0 };

/// Everything under BOX is named SECRET*, everything outside it KEEP*.
fn annotated_form(annots_by_reference: bool) -> Document {
    let keep = page_line(72, 700, "KEEPTEXT");
    let mut f = fixture(&[&keep, &keep]);
    let d = &mut f.doc;
    let ap = |d: &mut Document, s: &str| {
        let body = format!("/Tx BMC BT /F1 12 Tf 2 2 Td ({s}) Tj ET EMC");
        d.add_object(Stream::new(
            dictionary! { "Type" => "XObject", "Subtype" => "Form", "BBox" => rect(0, 0, 200, 20) },
            body.into_bytes(),
        ))
    };

    let note = d.new_object_id();
    // The pop-up window sits OUTSIDE the box and still carries the note.
    let popup = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Popup", "Rect" => rect(400, 100, 500, 200),
        "Parent" => note, "Contents" => text("SECRETPOPUP"),
    });
    d.objects.insert(
        note,
        dictionary! {
            "Type" => "Annot", "Subtype" => "Text", "Rect" => rect(100, 580, 120, 600),
            "Contents" => utf16("SECRETNOTE"), "T" => text("SECRETAUTHOR"), "Popup" => popup,
        }
        .into(),
    );
    let reply = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Text", "Rect" => rect(400, 300, 420, 320),
        "Contents" => text("SECRETREPLY"), "IRT" => note,
    });
    let link = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Link", "Rect" => rect(100, 540, 300, 560),
        "StructParent" => 0,
        "A" => dictionary! { "S" => "URI", "URI" => text("mailto:SECRETLINK") },
    });

    // One field shown twice: under the box on page 1 and again on page 2.
    let field = d.new_object_id();
    let ap1 = ap(d, "SECRETSTREAMA");
    let ap2 = ap(d, "SECRETSTREAMB");
    let w1 = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "Rect" => rect(100, 500, 300, 520),
        "Parent" => field, "AP" => dictionary! { "N" => ap1 },
    });
    let w2 = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "Rect" => rect(100, 100, 300, 120),
        "Parent" => field, "AP" => dictionary! { "N" => ap2 },
    });
    d.objects.insert(
        field,
        dictionary! {
            "FT" => "Tx", "T" => text("shared"), "Kids" => vec![w1.into(), w2.into()],
            "V" => text("SECRETVALUE"), "DV" => text("SECRETDEFAULT"),
        }
        .into(),
    );
    // A merged field + widget, value held by a parent node.
    let group = d.new_object_id();
    let ap3 = ap(d, "SECRETSTREAMC");
    let merged = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Tx", "T" => text("only"),
        "Rect" => rect(100, 460, 300, 480), "Parent" => group, "TU" => text("SECRETTIP"),
        "V" => utf16("SECRETMERGED"), "AP" => dictionary! { "N" => ap3 },
    });
    d.objects.insert(
        group,
        dictionary! { "T" => text("group"), "Kids" => vec![merged.into()], "V" => text("SECRETPARENT") }.into(),
    );

    let keep_note = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Text", "Rect" => rect(500, 700, 520, 720),
        "Contents" => text("KEEPNOTE"),
    });
    let keep_link = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Link", "Rect" => rect(400, 650, 500, 670),
        "A" => dictionary! { "S" => "URI", "URI" => text("https://KEEPLINK.example") },
    });
    let ap4 = ap(d, "KEEPSTREAM");
    let keep_field = d.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Tx", "T" => text("KEEPNAME"),
        "Rect" => rect(400, 500, 500, 520), "V" => text("KEEPVALUE"), "AP" => dictionary! { "N" => ap4 },
    });

    let annots: Vec<Object> =
        [note, popup, reply, link, w1, merged, keep_note, keep_link, keep_field].map(Object::from).to_vec();
    let annots = if annots_by_reference { d.add_object(annots).into() } else { Object::Array(annots) };
    d.get_dictionary_mut(f.page_ids[0]).unwrap().set("Annots", annots);
    d.get_dictionary_mut(f.page_ids[1]).unwrap().set("Annots", vec![Object::from(w2)]);

    // Tagged-PDF description of the link, and an XFA copy of the form data.
    let root = d.new_object_id();
    let elem = d.add_object(dictionary! {
        "Type" => "StructElem", "S" => "Link", "P" => root, "Alt" => text("SECRETALT"),
        "K" => dictionary! { "Type" => "OBJR", "Obj" => link, "Pg" => f.page_ids[0] },
    });
    d.objects.insert(root, dictionary! { "Type" => "StructTreeRoot", "K" => vec![elem.into()] }.into());
    let xfa = d.add_object(Stream::new(dictionary! {}, b"<xfa>SECRETXFA</xfa>".to_vec()));
    let form = d.add_object(dictionary! {
        "Fields" => vec![field.into(), group.into(), keep_field.into()], "XFA" => xfa,
    });
    let cat = d.get_dictionary_mut(f.catalog_id).unwrap();
    cat.set("AcroForm", form);
    cat.set("StructTreeRoot", root);
    f.doc
}

const SECRETS: [&str; 17] = [
    "SECRETNOTE", "SECRETAUTHOR", "SECRETPOPUP", "SECRETREPLY", "SECRETLINK", "SECRETVALUE",
    "SECRETDEFAULT", "SECRETSTREAMA", "SECRETSTREAMB", "SECRETSTREAMC", "SECRETMERGED",
    "SECRETPARENT", "SECRETTIP", "SECRETALT", "SECRETXFA", "SECRET", "mailto",
];
const KEEPS: [&str; 6] = ["KEEPTEXT", "KEEPNOTE", "KEEPLINK", "KEEPNAME", "KEEPVALUE", "KEEPSTREAM"];

/// Notes, links and form values under a black box must be gone from the saved
/// file itself, and nothing outside the box may go with them.
#[test]
fn redaction_removes_notes_links_and_field_values_from_the_file() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    for by_reference in [false, true] {
        let path = write_temp(annotated_form(by_reference), &format!("annots-{by_reference}"));
        let before = std::fs::read(&path).unwrap();
        for w in SECRETS.iter().chain(&KEEPS) {
            assert!(file_holds(&before, w), "fixture must start with {w}");
        }

        let mut docs = HashMap::new();
        let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
        redact(pdfium, &mut docs, info.id, 0, BOX);
        save_doc(pdfium, &mut docs, info.id, None, None).unwrap();

        let after = std::fs::read(&path).unwrap();
        let left: Vec<_> = SECRETS.iter().filter(|w| file_holds(&after, w)).collect();
        assert!(left.is_empty(), "still in the file (annots by reference: {by_reference}): {left:?}");
        let lost: Vec<_> = KEEPS.iter().filter(|w| !file_holds(&after, w)).collect();
        assert!(lost.is_empty(), "removed from outside the box: {lost:?}");
        let _ = std::fs::remove_file(path);
    }
}

fn verify(docs: &mut HashMap<u32, OpenDoc>, id: u32) -> RedactVerification {
    let region =
        VerifyRegion { page: 0, left: BOX.left, bottom: BOX.bottom, right: BOX.right, top: BOX.top };
    verify_redactions(docs, id, &[region], &[], find_qpdf(None).as_deref()).unwrap()
}

/// The report has to see notes, links and fields too, and own up to the ones it
/// cannot judge: it may only say "Verified" when nothing is left unchecked.
#[test]
fn verification_covers_notes_links_and_fields() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let path = write_temp(annotated_form(false), "verify");
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    let kinds: Vec<String> =
        verify(&mut docs, info.id).leftover_annotations.into_iter().map(|l| l.kind).collect();
    assert_eq!(kinds, ["note or mark", "link", "form field", "form field"]);

    let out = redact(pdfium, &mut docs, info.id, 0, BOX);
    assert_eq!((out.removed_notes, out.removed_links, out.removed_fields), (2, 1, 2));
    let clean = verify(&mut docs, info.id);
    assert!(clean.leftover_annotations.is_empty());
    let u = clean.unchecked;
    assert_eq!(
        (u.unplaced_objects, u.unplaced_annotations, u.descriptions, u.annotations_error),
        (0, 0, 0, None)
    );
    let _ = std::fs::remove_file(path);

    // A note with no position, and a description of page content in words.
    let mut f = fixture(&[&page_line(72, 700, "KEEPTEXT")]);
    let lost = f.doc.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Text", "Contents" => text("where am I"),
    });
    f.doc.get_dictionary_mut(f.page_ids[0]).unwrap().set("Annots", vec![Object::from(lost)]);
    let root = f.doc.new_object_id();
    let elem = f.doc.add_object(dictionary! {
        "Type" => "StructElem", "S" => "Figure", "P" => root, "Pg" => f.page_ids[0],
        "Alt" => text("a photo of someone"), "K" => 0,
    });
    f.doc.objects.insert(root, dictionary! { "Type" => "StructTreeRoot", "K" => elem }.into());
    f.doc.get_dictionary_mut(f.catalog_id).unwrap().set("StructTreeRoot", root);
    let path = write_temp(f.doc, "verify-unknown");
    let info = open_doc(pdfium, &mut docs, &mut 9, path.clone(), None).unwrap();
    redact(pdfium, &mut docs, info.id, 0, BOX);
    let u = verify(&mut docs, info.id).unchecked;
    assert_eq!((u.unplaced_annotations, u.descriptions), (1, 1));
    let _ = std::fs::remove_file(path);
}

/// A password-protected form is redacted too, and stays protected.
#[test]
fn redaction_works_on_a_protected_file() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let Some(qpdf) = find_qpdf(None) else { return };
    let path = write_temp(annotated_form(true), "protected");
    let mut docs = HashMap::new();
    let mut next = 1;
    let info = open_doc(pdfium, &mut docs, &mut next, path.clone(), None).unwrap();
    docs.get_mut(&info.id).unwrap().save_password = Some("pw12".into());
    save_doc(pdfium, &mut docs, info.id, None, Some(&qpdf)).unwrap();

    let open = |docs: &mut _, next: &mut _| open_doc(pdfium, docs, next, path.clone(), Some("pw12".into()));
    let info = open(&mut docs, &mut next).unwrap();
    redact(pdfium, &mut docs, info.id, 0, BOX);
    save_doc(pdfium, &mut docs, info.id, None, Some(&qpdf)).unwrap();
    assert_eq!(
        open_doc(pdfium, &mut docs, &mut next, path.clone(), None).unwrap_err(),
        "PASSWORD_REQUIRED"
    );
    let info = open(&mut docs, &mut next).unwrap();
    let plain = snapshot_plain_bytes(&mut docs, info.id, Some(&qpdf)).unwrap();
    assert!(!file_holds(&plain, "SECRET") && file_holds(&plain, "KEEPVALUE"));
    let _ = std::fs::remove_file(path);
}

/// Page text and pictures: the bytes must leave the file, not only the page.
#[test]
fn redacted_text_and_image_data_leave_the_file() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let body = page_line(100, 500, "SECRETPAGE")
        + "q 100 0 0 50 100 400 cm /Im0 Do Q\n"
        + "/Span << /ActualText (SECRETACTUAL) >> BDC\n"
        + &page_line(100, 560, "x")
        + "EMC\n"
        + &page_line(72, 700, "KEEPTEXT");
    let mut f = fixture(&[&body]);
    let pixels = b"SECRETPIXELS".repeat(4); // 4x4 RGB
    let image = f.doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Image", "Width" => 4, "Height" => 4,
            "ColorSpace" => "DeviceRGB", "BitsPerComponent" => 8,
        },
        pixels,
    ));
    f.doc
        .get_dictionary_mut(f.page_ids[0])
        .and_then(|p| p.get_mut(b"Resources"))
        .and_then(|r| r.as_dict_mut())
        .unwrap()
        .set("XObject", dictionary! { "Im0" => image });
    let path = write_temp(f.doc, "content");
    let words = ["SECRETPAGE", "SECRETPIXELS", "SECRETACTUAL"];
    let before = std::fs::read(&path).unwrap();
    assert!(words.iter().all(|w| file_holds(&before, w)));

    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    let out = redact(pdfium, &mut docs, info.id, 0, BOX);
    assert_eq!((out.removed_text, out.removed_images), (2, 1));
    save_doc(pdfium, &mut docs, info.id, None, None).unwrap();
    let after = std::fs::read(&path).unwrap();
    let left: Vec<_> = words.iter().filter(|w| file_holds(&after, w)).collect();
    assert!(left.is_empty(), "still in the file: {left:?}");
    assert!(page_text(&docs, info.id, 0).unwrap().contains("KEEPTEXT"));
    let _ = std::fs::remove_file(path);
}

/// The screen shows the cropped page, so a box drawn at a place on the screen
/// must hide what is at that place, whatever the crop offset or rotation.
#[test]
fn redaction_box_lands_where_it_was_drawn_on_a_cropped_page() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    for (rotate, inherited) in [(0, false), (0, true), (90, false), (180, false), (270, false)] {
        let label = format!("rotate {rotate}, crop inherited: {inherited}");
        let body = page_line(150, 300, "SECRETCROP") + &page_line(300, 600, "KEEPCROP");
        let mut f = fixture(&[&body]);
        let holder = if inherited { f.pages_id } else { f.page_ids[0] };
        f.doc.get_dictionary_mut(holder).unwrap().set("CropBox", rect(100, 200, 500, 700));
        f.doc.get_dictionary_mut(f.page_ids[0]).unwrap().set("Rotate", rotate);
        let path = write_temp(f.doc, "crop");

        let mut docs = HashMap::new();
        let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
        // Where the word is on SCREEN: the bottom-left corner of the word's box,
        // worked out by hand from the crop box (400 x 500, corner at 100,200).
        let (x, y) = (50.0, 100.0);
        let (sx, sy) = match rotate {
            0 => (x, y),
            90 => (y, 400.0 - x),
            180 => (400.0 - x, 500.0 - y),
            _ => (500.0 - y, x),
        };
        let hit = &search_document(&docs, info.id, "SECRETCROP", true).unwrap()[0];
        let near = |a: f32, b: f32| (a - b).abs() < 6.0;
        assert!(
            (near(hit.left, sx) || near(hit.right, sx)) && (near(hit.bottom, sy) || near(hit.top, sy)),
            "{label}: search marks ({}, {})-({}, {}), the word is at ({sx}, {sy})",
            hit.left, hit.bottom, hit.right, hit.top
        );

        let drawn = RedactRect { left: hit.left, bottom: hit.bottom, right: hit.right, top: hit.top };
        redact(pdfium, &mut docs, info.id, 0, drawn);
        let now = page_text(&docs, info.id, 0).unwrap();
        assert!(!now.contains("SECRETCROP") && now.contains("KEEPCROP"), "{label}: {now}");

        // The black box is painted on the same spot.
        let w = info.pages[0].width as u32;
        let png = render_page(&docs, info.id, 0, w, false).unwrap().data_url;
        let png = base64::engine::general_purpose::STANDARD.decode(png.split(',').nth(1).unwrap()).unwrap();
        let img = image::load_from_memory(&png).unwrap().to_rgb8();
        let px = ((hit.left + hit.right) / 2.0) as u32;
        let py = (info.pages[0].height - (hit.bottom + hit.top) / 2.0) as u32;
        assert_eq!(img.get_pixel(px, py).0, [0, 0, 0], "{label}: no black at ({px}, {py})");
        let _ = std::fs::remove_file(path);
    }
}

/// Marks made on a cropped page show where they were drawn, before and after saving.
#[test]
fn highlight_lands_where_it_was_drawn_on_a_cropped_page() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let mut f = fixture(&[""]);
    f.doc.get_dictionary_mut(f.page_ids[0]).unwrap().set("CropBox", rect(100, 200, 500, 700));
    let path = write_temp(f.doc, "crop-highlight");
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    let yellow = Rgba { r: 255, g: 220, b: 60, a: 128 };
    add_highlight(&mut docs, info.id, 0, 50.0, 100.0, 150.0, 120.0, yellow).unwrap();
    for when in ["before saving", "after saving"] {
        let png = render_page(&docs, info.id, 0, 400, false).unwrap().data_url;
        let png = base64::engine::general_purpose::STANDARD.decode(png.split(',').nth(1).unwrap()).unwrap();
        let px = image::load_from_memory(&png).unwrap().to_rgb8().get_pixel(100, 500 - 110).0;
        assert!(px[0] > 200 && px[2] < 200, "{when}: {px:?}");
        save_doc(pdfium, &mut docs, info.id, None, None).unwrap();
    }
    let _ = std::fs::remove_file(path);
}

/// A merge that fails part-way must leave the document as it was.
#[test]
fn failed_merge_leaves_the_document_unchanged() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let base = write_temp(fixture(&["", ""]).doc, "merge-base");
    let good = write_temp(fixture(&["", "", ""]).doc, "merge-good");
    let bad = std::env::temp_dir().join("pdez-safety-merge-bad.pdf");
    std::fs::write(&bad, b"not a pdf").unwrap();

    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, base.clone(), None).unwrap();
    assert!(merge_append(pdfium, &mut docs, info.id, &[good.clone(), bad.clone()]).is_err());
    assert_eq!(docs[&info.id].doc.pages().len(), 2, "pages of the first file were left behind");
    for p in [base, good, bad] {
        let _ = std::fs::remove_file(p);
    }
}

/// Clicking a line and leaving without typing must not touch it. A subset font
/// used to be swapped for Helvetica.
#[test]
fn unchanged_text_keeps_its_font() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let mut f = fixture(&[&page_line(100, 500, "Same words")]);
    let font = f
        .doc
        .objects
        .values_mut()
        .filter_map(|o| o.as_dict_mut().ok())
        .find(|d| d.has(b"BaseFont"))
        .unwrap();
    font.set("BaseFont", "ABCDEF+TimesNewRoman");
    let path = write_temp(f.doc, "font");

    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    let font_of = |docs: &HashMap<u32, OpenDoc>| {
        let page = docs[&info.id].doc.pages().get(0).unwrap();
        let object = page.objects().get(0).unwrap();
        let name = object.as_text_object().unwrap().font().name();
        name
    };
    let before = font_of(&docs);
    assert!(before.contains('+'), "fixture needs a subset font, got {before}");
    set_text_object(&mut docs, info.id, 0, 0, "Same words").unwrap();
    assert_eq!(font_of(&docs), before);
    let _ = std::fs::remove_file(path);
}

/// Saving must put a finished file in place of the old one, never empty the
/// only copy and refill it: someone reading the old file still gets all of it.
#[test]
fn save_replaces_the_file_instead_of_writing_over_it() {
    use std::io::Read;
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let path = write_temp(fixture(&["", "", ""]).doc, "replace");
    let before = std::fs::read(&path).unwrap();
    let mut old_copy = std::fs::File::open(&path).unwrap();

    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    delete_pages(&mut docs, info.id, vec![0]).unwrap();
    save_doc(pdfium, &mut docs, info.id, None, None).unwrap();

    let mut seen = Vec::new();
    old_copy.read_to_end(&mut seen).unwrap();
    assert!(seen == before, "the old file was written over in place");
    let again = open_doc(pdfium, &mut docs, &mut 5, path.clone(), None).unwrap();
    assert_eq!(again.page_count, 2);
    let _ = std::fs::remove_file(path);
}
