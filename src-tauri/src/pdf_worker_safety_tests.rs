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
    let has = |n: &[u8]| haystack.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    let hex = |n: &[u8]| n.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let in_any_form = |n: &[u8]| has(n) || has(hex(n).as_bytes());
    in_any_form(word.as_bytes()) || in_any_form(&wide)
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
        (u.unplaced_objects, u.unplaced_annotations, u.descriptions, u.file_error),
        (0, 0, 0, None)
    );
    let _ = std::fs::remove_file(path);

    // A note with no position, and a description that names no page.
    let mut f = fixture(&[&page_line(72, 700, "KEEPTEXT")]);
    let lost = f.doc.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Text", "Contents" => text("where am I"),
    });
    f.doc.get_dictionary_mut(f.page_ids[0]).unwrap().set("Annots", vec![Object::from(lost)]);
    let root = f.doc.new_object_id();
    let elem = f.doc.add_object(dictionary! {
        "Type" => "StructElem", "S" => "Figure", "P" => root,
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
    set_password(&mut docs, info.id, Some("pw12".into())).unwrap();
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

/// Where the two pages of `shared_fixture` keep their resource lists.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Lists {
    /// Both pages point at one resource dictionary.
    Shared,
    /// Neither page has one; it comes from the /Pages node above them.
    Inherited,
    /// Each page has its own, but both point at one /XObject list.
    SharedXObjects,
}

/// Page 1 paints a picture, and a form holding text and a second form with a
/// picture, all under BOX. Page 2 lists the same objects and paints `page_two`.
fn shared_fixture(lists: Lists, forms_own_resources: bool, page_two: &str) -> Document {
    let one = "q 100 0 0 50 100 400 cm /Im0 Do Q\n/Fm0 Do\n/Span /MC0 BDC\n".to_string()
        + &page_line(100, 560, "x")
        + "EMC\n"
        + &page_line(72, 700, "KEEPTEXT");
    let two = page_line(72, 700, "KEEPTWO") + "/FmKeep Do\n" + page_two;
    let mut f = fixture(&[&one, &two]);
    let d = &mut f.doc;
    let packed = |dict: lopdf::Dictionary, body: String| {
        let mut s = Stream::new(dict, (body + &" ".repeat(400)).into_bytes());
        s.compress().unwrap();
        assert!(s.is_compressed());
        s
    };
    let picture = |pixels: &str| {
        let body = pixels.repeat(48 * 4 / pixels.len() + 1);
        packed(
            dictionary! {
                "Type" => "XObject", "Subtype" => "Image", "Width" => 8, "Height" => 8,
                "ColorSpace" => "DeviceRGB", "BitsPerComponent" => 8,
            },
            body,
        )
    };
    let im0 = d.add_object(picture("SECRETPIXELS"));
    let im1 = d.add_object(picture("SECRETDEEPPIX"));
    let font = d
        .objects
        .iter()
        .find(|(_, o)| o.as_dict().is_ok_and(|d| d.has(b"BaseFont")))
        .map(|(&id, _)| id)
        .unwrap();
    let form = |x: i64, y: i64, resources: Option<lopdf::Dictionary>, body: String| {
        let mut dict = dictionary! {
            "Type" => "XObject", "Subtype" => "Form", "BBox" => rect(0, 0, 200, 40),
            "Matrix" => vec![1.into(), 0.into(), 0.into(), 1.into(), x.into(), y.into()],
        };
        if let Some(r) = resources {
            dict.set("Resources", r);
        }
        packed(dict, body)
    };
    let fonts = || dictionary! { "F1" => font };
    let fm1 = d.add_object(form(
        0,
        0,
        forms_own_resources
            .then(|| dictionary! { "Font" => fonts(), "XObject" => dictionary! { "Im1" => im1 } }),
        page_line(5, 5, "SECRETNESTED") + "q 20 0 0 20 150 5 cm /Im1 Do Q\n",
    ));
    let fm0 = d.add_object(form(
        100,
        500,
        forms_own_resources
            .then(|| dictionary! { "Font" => fonts(), "XObject" => dictionary! { "Fm1" => fm1 } }),
        page_line(5, 22, "SECRETFORM") + "/Fm1 Do\n",
    ));
    let keep = d.add_object(form(
        72,
        200,
        Some(dictionary! { "Font" => fonts() }),
        page_line(5, 5, "KEEPFORM"),
    ));
    let mut names = dictionary! { "Im0" => im0, "Fm0" => fm0, "FmKeep" => keep };
    if !forms_own_resources {
        names.set("Fm1", fm1);
        names.set("Im1", im1);
    }
    let resources = |names: Object| {
        dictionary! {
            "Font" => fonts(), "XObject" => names,
            "Properties" => dictionary! {
                "MC0" => dictionary! { "ActualText" => text("SECRETPROP") },
            },
        }
    };
    match lists {
        Lists::Shared => {
            let r = d.add_object(resources(names.into()));
            for p in &f.page_ids {
                d.get_dictionary_mut(*p).unwrap().set("Resources", r);
            }
        }
        Lists::Inherited => {
            d.get_dictionary_mut(f.pages_id).unwrap().set("Resources", resources(names.into()));
            for p in &f.page_ids {
                d.get_dictionary_mut(*p).unwrap().remove(b"Resources");
            }
        }
        Lists::SharedXObjects => {
            let names = d.add_object(names);
            for (i, p) in f.page_ids.iter().enumerate() {
                let mut r = resources(names.into());
                if i == 1 {
                    r.remove(b"Properties");
                }
                d.get_dictionary_mut(*p).unwrap().set("Resources", r);
            }
        }
    }
    f.doc
}

const HIDDEN: [&str; 6] =
    ["SECRETPIXELS", "SECRETDEEPPIX", "SECRETFORM", "SECRETNESTED", "SECRETPROP", "SECRET"];

/// Pages often share or inherit one resource list. What a redaction takes off
/// one page must not stay in the file just because that list still names it.
#[test]
fn redacted_pictures_and_forms_leave_shared_resource_lists() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let mut leaks = Vec::new();
    for lists in [Lists::Shared, Lists::Inherited, Lists::SharedXObjects] {
        for own in [true, false] {
            let label = format!("{lists:?}, forms with their own resources: {own}");
            let path = write_temp(shared_fixture(lists, own, ""), "shared");
            let before = std::fs::read(&path).unwrap();
            for w in HIDDEN {
                assert!(file_holds(&before, w), "fixture must start with {w}: {label}");
            }
            let mut docs = HashMap::new();
            let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
            let out = redact(pdfium, &mut docs, info.id, 0, BOX);
            assert_eq!((out.removed_text, out.removed_images, out.removed_other), (1, 1, 1), "{label}");
            let found = verify(&mut docs, info.id);
            let u = found.unchecked;
            assert_eq!(
                (found.still_stored, u.still_shown, u.unreadable_pages, u.file_error),
                (0, vec![], vec![], None),
                "{label}"
            );
            save(pdfium, &mut docs, info.id, None);
            let after = std::fs::read(&path).unwrap();
            let left: Vec<_> = HIDDEN.iter().filter(|w| file_holds(&after, w)).collect();
            if !left.is_empty() {
                leaks.push(format!("{label}: {left:?}"));
            }
            assert!(page_text(&docs, info.id, 0).unwrap().contains("KEEPTEXT"), "{label}");
            let two = page_text(&docs, info.id, 1).unwrap();
            assert!(two.contains("KEEPTWO") && two.contains("KEEPFORM"), "{label}: {two}");
            let _ = std::fs::remove_file(path);
        }
    }
    assert!(leaks.is_empty(), "still in the file:\n{}", leaks.join("\n"));
}

/// A page can carry a preview picture and private data of the program that made
/// it; both can repeat what a box hides.
#[test]
fn redaction_removes_the_preview_picture_and_private_program_data() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let mut f = fixture(&[&page_line(72, 700, "KEEPTEXT")]);
    let d = &mut f.doc;
    let thumb = d.add_object(Stream::new(
        dictionary! {
            "Width" => 4, "Height" => 4, "ColorSpace" => "DeviceRGB", "BitsPerComponent" => 8,
        },
        b"SECRETTHUMBS".repeat(4),
    ));
    let private = |d: &mut Document, s: &str| {
        let data = d.add_object(Stream::new(dictionary! {}, s.as_bytes().to_vec()));
        dictionary! { "SomeApp" => dictionary! { "Private" => data } }
    };
    let on_page = private(d, "SECRETPAGEDATA");
    let on_file = private(d, "SECRETFILEDATA");
    let page = d.get_dictionary_mut(f.page_ids[0]).unwrap();
    page.set("Thumb", thumb);
    page.set("PieceInfo", on_page);
    d.get_dictionary_mut(f.catalog_id).unwrap().set("PieceInfo", on_file);
    let path = write_temp(f.doc, "thumb");
    let words = ["SECRETTHUMBS", "SECRETPAGEDATA", "SECRETFILEDATA"];
    let before = std::fs::read(&path).unwrap();
    assert!(words.iter().all(|w| file_holds(&before, w)));

    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    redact(pdfium, &mut docs, info.id, 0, BOX);
    save(pdfium, &mut docs, info.id, None);
    let after = std::fs::read(&path).unwrap();
    let left: Vec<_> = words.iter().filter(|w| file_holds(&after, w)).collect();
    assert!(left.is_empty(), "still in the file: {left:?}");
    let _ = std::fs::remove_file(path);
}

/// A signature covers the exact bytes of the file, so a file nobody changed is
/// copied, not rebuilt.
#[test]
fn an_unchanged_file_is_saved_byte_for_byte() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let path = std::env::temp_dir().join("pdez-safety-signed.pdf");
    let copy = std::env::temp_dir().join("pdez-safety-signed-copy.pdf");
    let signed = signed_file();
    std::fs::write(&path, &signed).unwrap();
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    save(pdfium, &mut docs, info.id, Some(copy.clone()));
    let same = std::fs::read(&copy).unwrap() == signed;
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(copy);
    assert!(same, "Save as rebuilt a signed file nobody edited");
}

fn signed_file() -> Vec<u8> {
    let params = crate::sign::SignParams {
        reason: String::new(),
        name: String::new(),
        location: String::new(),
    };
    let pfx = crate::sign::test_support::make_test_pfx("zuga");
    let signed =
        crate::sign::sign_pdf(crate::sign::test_support::minimal_pdf(), &pfx, "zuga", &params);
    signed.unwrap()
}

fn save(pdfium: &'static Pdfium, docs: &mut HashMap<u32, OpenDoc>, id: u32, path: Option<PathBuf>) {
    save_doc(pdfium, docs, id, path, find_qpdf(None).as_deref()).unwrap();
}

/// When another page really paints what was removed, it stays there, and the
/// check says on which page.
#[test]
fn what_another_page_still_paints_is_kept_and_reported() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    for (page_two, kept, erased) in [
        ("q 50 0 0 50 400 100 cm /Im0 Do Q\n", "SECRETPIXELS", "SECRETFORM"),
        // The nested form only: its text and picture stay, the rest goes.
        ("/Fm1 Do\n", "SECRETDEEPPIX", "SECRETPIXELS"),
    ] {
        let path = write_temp(shared_fixture(Lists::Shared, false, page_two), "painted-twice");
        let mut docs = HashMap::new();
        let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
        redact(pdfium, &mut docs, info.id, 0, BOX);
        let found = verify(&mut docs, info.id);
        assert_eq!((found.unchecked.still_shown, found.still_stored), (vec![1], 0), "{page_two}");
        save(pdfium, &mut docs, info.id, None);
        let after = std::fs::read(&path).unwrap();
        assert!(file_holds(&after, kept), "page 2 lost {kept}");
        assert!(!file_holds(&after, erased), "{erased} is still in the file");
        let _ = std::fs::remove_file(path);
    }
}

/// The rule: "Verified" needs every part to have been read. A page whose
/// drawing instructions we cannot unpack may paint anything.
#[test]
fn an_unreadable_page_is_never_verified() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let run_length = |s: &str| {
        let chunks = s.as_bytes().chunks(128);
        let mut out: Vec<u8> =
            chunks.flat_map(|c| [&[c.len() as u8 - 1], c].concat()).collect();
        out.push(128);
        Stream::new(dictionary! { "Filter" => "RunLengthDecode" }, out)
    };
    let mut damaged = Stream::new(dictionary! {}, page_line(72, 700, "KEEPTWO").repeat(20).into());
    damaged.compress().unwrap();
    damaged.content.truncate(damaged.content.len() / 2);
    for (label, body) in [
        ("format we cannot unpack", run_length("q 50 0 0 50 400 100 cm /Im0 Do Q\n")),
        ("damaged data", damaged),
    ] {
        let mut doc = shared_fixture(Lists::Shared, true, "");
        let body = doc.add_object(body);
        let second = doc.get_pages()[&2];
        doc.get_dictionary_mut(second).unwrap().set("Contents", body);
        let path = write_temp(doc, "unreadable");
        let mut docs = HashMap::new();
        let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
        redact(pdfium, &mut docs, info.id, 0, BOX);
        assert_eq!(verify(&mut docs, info.id).unchecked.unreadable_pages, [1], "{label}");
        let _ = std::fs::remove_file(path);
    }
}

/// A removed picture that ends up in the file again, by whatever route, is
/// found even though no page shows it.
#[test]
fn a_removed_picture_hidden_elsewhere_in_the_file_is_found() {
    let doc = shared_fixture(Lists::Shared, true, "");
    let mut before = Vec::new();
    doc.clone().save_to(&mut before).unwrap();
    let mut without = doc.clone();
    let first = doc.get_pages()[&1];
    let body = without.add_object(Stream::new(dictionary! {}, page_line(72, 700, "KEEPTEXT").into()));
    without.get_dictionary_mut(first).unwrap().set("Contents", body);
    let mut after = Vec::new();
    without.clone().save_to(&mut after).unwrap();

    let (clean, erased) = crate::redact::clean_up(&before, &after, 0, 2).unwrap();
    let found = crate::redact::inspect(&clean, 2, &Default::default(), &erased).unwrap();
    assert_eq!(found.still_stored, 0);
    assert!(!file_holds(&clean, "SECRET") && file_holds(&clean, "KEEPFORM"));
    let found = crate::redact::inspect(&after, 2, &Default::default(), &erased).unwrap();
    assert_eq!(found.still_stored, 4, "two pictures and two forms");
}

/// Saving edits to a signed file ends its signature, so it needs a yes first.
#[test]
fn saving_edits_to_a_signed_file_needs_a_yes() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let path = std::env::temp_dir().join("pdez-safety-signed-edit.pdf");
    let signed = signed_file();
    std::fs::write(&path, &signed).unwrap();
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    rotate_pages(&mut docs, info.id, &[0], 1).unwrap();
    let refused = save_doc(pdfium, &mut docs, info.id, None, None).unwrap_err();
    assert_eq!(refused, SIGNATURE_WILL_END);
    assert!(std::fs::read(&path).unwrap() == signed, "the signed file was touched");

    docs.get_mut(&info.id).unwrap().signed = false; // what the yes does
    save_doc(pdfium, &mut docs, info.id, None, None).unwrap();
    let after = std::fs::read(&path).unwrap();
    assert!(after != signed && !crate::sign::is_signed(&after));
    let _ = std::fs::remove_file(path);
}

/// The copy shortcut must never win over an edit, or over a file that changed
/// on the disk since it was opened.
#[test]
fn an_unedited_document_does_not_copy_a_file_that_changed() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let path = write_temp(fixture(&["", ""]).doc, "changed");
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    std::fs::write(&path, b"someone else's data").unwrap();
    save_doc(pdfium, &mut docs, info.id, None, None).unwrap();
    let again = open_doc(pdfium, &mut docs, &mut 5, path.clone(), None).unwrap();
    assert_eq!(again.page_count, 2);
    let _ = std::fs::remove_file(path);
}

/// Clearing resource lists must not take anything another page needs: every
/// other page of real files looks exactly as before.
#[test]
fn redacting_one_page_leaves_the_others_as_they_were() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testdata");
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
        .map(|d| d.filter_map(|e| Some(e.ok()?.path())).collect())
        .unwrap_or_default();
    files.retain(|p| p.extension().is_some_and(|e| e == "pdf"));
    for lists in [Lists::Shared, Lists::Inherited, Lists::SharedXObjects] {
        let doc = shared_fixture(lists, true, "q 50 0 0 50 400 100 cm /Im0 Do Q\n");
        files.push(write_temp(doc, &format!("others-{lists:?}")));
    }
    let mut compared = 0;
    for path in &files {
        let mut docs = HashMap::new();
        let Ok(info) = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None) else { continue };
        let others = 1..info.page_count.min(8);
        let look = |docs: &HashMap<u32, OpenDoc>| -> Vec<String> {
            others.clone().map(|i| render_page(docs, info.id, i, 500, false).unwrap().data_url).collect()
        };
        let before = look(&docs);
        let all = RedactRect { left: 0.0, bottom: 0.0, right: 9999.0, top: 9999.0 };
        redact(pdfium, &mut docs, info.id, 0, all);
        assert!(look(&docs) == before, "another page changed in {}", path.display());
        compared += before.len();
    }
    assert!(compared >= 3);
}

/// One reading text can cover words inside and outside the box. The words that
/// stay must not keep the whole of it, wherever it is written.
#[test]
fn reading_text_leaves_the_redacted_page() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let keep = page_line(72, 700, "KEEPTEXT");
    let span = |open: &str| format!("{open}\n{}{keep}EMC\n", page_line(100, 500, "hidden"));
    let one = span("/Span <</ActualText (SECRETINLINE) /Lang (en) >> BDC")
        + &span("/Figure <</MCID 0 /Alt <FEFF005300450043005200450054> /E(SECRET\\)E)>> BDC")
        + &span("/Span /MC0 BDC")
        + "BI /W 1 /H 1 /BPC 8 /CS /G ID \x28 EI\n"
        + "/Point <</ActualText (SECRETPOINT)>> DP\n/FmStay Do\n";
    let two = format!("/Span <</ActualText (KEEPINLINE)>> BDC\n{keep}EMC\n/Span /MC1 BDC\n{keep}EMC\n");
    let mut f = fixture(&[&one, &two]);
    let d = &mut f.doc;
    let stay = d.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Form", "BBox" => rect(0, 0, 100, 40),
            "Matrix" => vec![1.into(), 0.into(), 0.into(), 1.into(), 400.into(), 100.into()],
        },
        b"/Span <</ActualText (SECRETINFORM)>> BDC 0 0 10 10 re f EMC".to_vec(),
    ));
    let named = d.add_object(dictionary! { "ActualText" => text("SECRETNAMED"), "MCID" => 1 });
    let lists = d
        .get_dictionary_mut(f.page_ids[0])
        .and_then(|p| p.get_mut(b"Resources"))
        .and_then(|r| r.as_dict_mut())
        .unwrap();
    lists.set("XObject", dictionary! { "FmStay" => stay });
    // Shared by both pages: page 2 uses one entry, nobody uses the last.
    lists.set("Properties", dictionary! {
        "MC0" => named,
        "MC1" => dictionary! { "ActualText" => text("KEEPNAMED") },
        "MC2" => dictionary! { "Alt" => text("SECRETUNUSED") },
    });
    let lists = lists.clone();
    let lists = d.add_object(lists);
    for p in &f.page_ids {
        d.get_dictionary_mut(*p).unwrap().set("Resources", lists);
    }

    // Document > (section on page 1 > figure, figure on page 2).
    let (root, top, section) = (d.new_object_id(), d.new_object_id(), d.new_object_id());
    let figure = d.add_object(dictionary! {
        "Type" => "StructElem", "S" => "Figure", "P" => section,
        "Alt" => text("SECRETFIGURE"), "T" => text("SECRETTITLE"),
        "K" => vec![dictionary! { "Type" => "MCR", "Pg" => f.page_ids[0], "MCID" => 0 }.into()],
    });
    let other = d.add_object(dictionary! {
        "Type" => "StructElem", "S" => "Figure", "P" => top, "Pg" => f.page_ids[1],
        "Alt" => text("KEEPFIGURE"), "K" => 0,
    });
    let inline = dictionary! {
        "Type" => "StructElem", "S" => "Span", "P" => section, "Pg" => f.page_ids[0],
        "E" => text("SECRETEXPANSION"), "K" => 1,
    };
    d.objects.insert(section, dictionary! {
        "Type" => "StructElem", "S" => "Sect", "P" => top, "ActualText" => text("SECRETSECTION"),
        "K" => vec![figure.into(), inline.into()],
    }.into());
    d.objects.insert(top, dictionary! {
        "Type" => "StructElem", "S" => "Document", "P" => root, "Alt" => text("SECRETDOCUMENT"),
        "K" => vec![section.into(), other.into()],
    }.into());
    d.objects.insert(root, dictionary! { "Type" => "StructTreeRoot", "K" => top }.into());
    d.get_dictionary_mut(f.catalog_id).unwrap().set("StructTreeRoot", root);

    let path = write_temp(f.doc, "reading-text");
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    assert!(verify(&mut docs, info.id).unchecked.descriptions > 0);
    let out = redact(pdfium, &mut docs, info.id, 0, BOX);
    // 4 on the page, 1 in the form, 2 in the list, 4 in the tags.
    assert_eq!(out.removed_descriptions, 11);
    let u = verify(&mut docs, info.id).unchecked;
    assert_eq!((u.descriptions, u.unreadable_pages), (0, vec![]));
    save(pdfium, &mut docs, info.id, None);
    let after = std::fs::read(&path).unwrap();
    let words = [
        "SECRETINLINE", "SECRET\\)E", "SECRETPOINT", "SECRETINFORM", "SECRETNAMED", "SECRETFIGURE",
        "SECRETTITLE", "SECRETEXPANSION", "SECRETSECTION", "SECRETDOCUMENT", "SECRET",
    ];
    let left: Vec<_> = words.iter().filter(|w| file_holds(&after, w)).collect();
    assert!(left.is_empty(), "still in the file: {left:?}");
    for word in ["KEEPINLINE", "KEEPFIGURE", "KEEPNAMED"] {
        assert!(file_holds(&after, word), "{word} belongs to page 2");
    }
    assert!(page_text(&docs, info.id, 0).unwrap().contains("KEEPTEXT"));
    let _ = std::fs::remove_file(path);
}

/// The one test that has to hold whatever else changes: the same word in every
/// place redaction handles, and nowhere in the saved file afterwards.
#[test]
fn a_secret_in_every_place_is_nowhere_in_the_saved_file() {
    const WORD: &str = "SECRETWORD";
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    for lists_shared in [false, true] {
        let mut doc = annotated_form(true);
        let pages: Vec<ObjectId> = doc.get_pages().into_values().collect();
        let d = &mut doc;
        // Notes, pop-ups, replies, links, fields, their looks, XFA and tags.
        fn rename(o: &mut Object) {
            let swap = |s: &mut Vec<u8>| {
                if holds(s, "SECRET") {
                    let wide = s.starts_with(&[0xFE, 0xFF]);
                    *s = if wide {
                        utf16(WORD).as_str().unwrap().to_vec()
                    } else {
                        let at = s.windows(6).position(|w| w == b"SECRET").unwrap();
                        let end = s[at..].iter().position(|b| !b.is_ascii_alphanumeric()).map_or(s.len(), |e| at + e);
                        [&s[..at], WORD.as_bytes(), &s[end..]].concat()
                    };
                }
            };
            match o {
                Object::String(s, _) => swap(s),
                Object::Array(a) => a.iter_mut().for_each(rename),
                Object::Dictionary(d) => d.iter_mut().for_each(|(_, o)| rename(o)),
                Object::Stream(s) => {
                    s.dict.iter_mut().for_each(|(_, o)| rename(o));
                    let mut body = s.content.clone();
                    swap(&mut body);
                    s.set_content(body);
                }
                _ => {}
            }
        }
        d.objects.values_mut().for_each(rename);

        let packed = |dict: lopdf::Dictionary, body: String| {
            let mut s = Stream::new(dict, (body + &" ".repeat(400)).into_bytes());
            s.compress().unwrap();
            s
        };
        let gray = |extra: Option<(&str, Object)>| {
            let mut dict = dictionary! {
                "Type" => "XObject", "Subtype" => "Image", "Width" => 20, "Height" => 20,
                "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8,
            };
            if let Some((key, value)) = extra {
                dict.set(key, value);
            }
            packed(dict, WORD.repeat(40))
        };
        let font = d
            .objects
            .iter()
            .find(|(_, o)| o.as_dict().is_ok_and(|d| d.has(b"BaseFont")))
            .map(|(&id, _)| id)
            .unwrap();
        let fonts = || dictionary! { "F1" => font };
        let form = |more: lopdf::Dictionary, x: i64, y: i64, body: String| {
            let mut dict = dictionary! {
                "Type" => "XObject", "Subtype" => "Form", "BBox" => rect(0, 0, 100, 40),
                "Matrix" => vec![1.into(), 0.into(), 0.into(), 1.into(), x.into(), y.into()],
            };
            dict.extend(&more);
            packed(dict, body)
        };
        let word = page_line(5, 5, WORD);
        let mask = d.add_object(gray(None));
        let image = d.add_object(gray(Some(("SMask", mask.into()))));
        let inner = d.add_object(form(
            dictionary! { "Resources" => dictionary! { "Font" => fonts() } }, 0, 0, word.clone(),
        ));
        let outer = d.add_object(form(
            dictionary! { "Resources" => dictionary! {
                "Font" => fonts(), "XObject" => dictionary! { "In" => inner },
            } },
            100, 400, word.clone() + "/In Do\n",
        ));
        let stay = d.add_object(form(
            dictionary! {}, 400, 100,
            format!("/Span <</ActualText ({WORD})>> BDC 0 0 10 10 re f EMC\n"),
        ));
        let tile = d.add_object(packed(
            dictionary! {
                "Type" => "Pattern", "PatternType" => 1, "PaintType" => 1, "TilingType" => 1,
                "BBox" => rect(0, 0, 100, 20), "XStep" => 100, "YStep" => 20,
                "Resources" => dictionary! { "Font" => fonts() },
            },
            word.clone(),
        ));
        let glow = d.add_object(form(
            dictionary! {
                "Resources" => dictionary! { "Font" => fonts() },
                "Group" => dictionary! { "S" => "Transparency", "CS" => "DeviceGray" },
            },
            0, 0, word.clone(),
        ));
        let state = d.add_object(dictionary! {
            "SMask" => dictionary! { "Type" => "Mask", "S" => "Luminosity", "G" => glow },
        });
        let letter = d.add_object(packed(
            dictionary! {}, format!("500 0 d0 0 0 400 400 re f\n%{WORD}\n"),
        ));
        let drawn_font = d.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type3", "FontBBox" => rect(0, 0, 500, 500),
            "FontMatrix" => vec![Object::Real(0.001), 0.into(), 0.into(), Object::Real(0.001), 0.into(), 0.into()],
            "CharProcs" => dictionary! { "a" => letter },
            "Encoding" => dictionary! { "Type" => "Encoding", "Differences" => vec![97.into(), "a".into()] },
            "FirstChar" => 97, "LastChar" => 97, "Widths" => vec![500.into()],
            "Resources" => dictionary! {},
        });
        let resources: Object = dictionary! {
            "Font" => dictionary! { "F1" => font, "F3" => drawn_font },
            "XObject" => dictionary! { "Im" => image, "Out" => outer, "Stay" => stay },
            "Pattern" => dictionary! { "Tile" => tile },
            "ExtGState" => dictionary! { "Glow" => state },
            "Properties" => dictionary! {
                "Named" => dictionary! { "ActualText" => text(WORD), "Alt" => utf16(WORD), "E" => text(WORD) },
            },
        }
        .into();
        let resources = if lists_shared { d.add_object(resources).into() } else { resources };
        let hex: String = WORD.bytes().map(|b| format!("{b:02X}")).collect();
        let body = page_line(100, 560, WORD)
            + &format!("/Span <</ActualText ({WORD}) /Alt <{hex}> /E ({WORD})>> BDC\n")
            + &page_line(100, 540, "x")
            + &page_line(72, 700, "KEEPTEXT")
            + "EMC\n/Span /Named BDC\n"
            + &page_line(100, 520, "x")
            + &page_line(72, 720, "KEEPTEXT")
            + "EMC\nq 100 0 0 50 100 450 cm /Im Do Q\n/Out Do\n/Stay Do\n"
            + "q /Pattern cs /Tile scn 220 450 60 60 re f Q\n"
            + "q /Glow gs 220 540 60 20 re f Q\n"
            + "BT /F3 18 Tf 200 580 Td (a) Tj ET\n";
        let body = d.add_object(packed(dictionary! {}, body));
        let thumb = d.add_object(gray(None));
        let private = |d: &mut Document| {
            let data = d.add_object(packed(dictionary! {}, WORD.to_string()));
            dictionary! { "App" => dictionary! { "Private" => data } }
        };
        let (on_page, on_file) = (private(d), private(d));
        let first = d.get_dictionary_mut(pages[0]).unwrap();
        first.set("Contents", body);
        first.set("Resources", resources.clone());
        first.set("Thumb", thumb);
        first.set("PieceInfo", on_page);
        if lists_shared {
            d.get_dictionary_mut(pages[1]).unwrap().set("Resources", resources);
        }
        let catalog = d.catalog_mut().unwrap();
        catalog.set("PieceInfo", on_file);
        let tags = catalog.get(b"StructTreeRoot").unwrap().as_reference().unwrap();
        let mut elem = dictionary! {
            "Type" => "StructElem", "S" => "Figure", "P" => tags, "Pg" => pages[0], "K" => 0,
        };
        for key in ["Alt", "ActualText", "E", "T"] {
            elem.set(key, text(WORD));
        }
        let elem = d.add_object(elem);
        d.get_dictionary_mut(tags).unwrap().get_mut(b"K").unwrap().as_array_mut().unwrap().push(elem.into());

        let path = write_temp(doc, "everywhere");
        let before = std::fs::read(&path).unwrap();
        assert!(file_holds(&before, WORD));
        let mut docs = HashMap::new();
        let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
        redact(pdfium, &mut docs, info.id, 0, BOX);
        save(pdfium, &mut docs, info.id, None);
        let after = std::fs::read(&path).unwrap();
        let mut places = Vec::new();
        for (id, o) in &Document::load_mem(&after).unwrap().objects {
            let mut one = Document::new();
            one.objects.insert((1, 0), o.clone());
            let mut bytes = Vec::new();
            one.trailer.set("Root", Object::Reference((1, 0)));
            one.save_to(&mut bytes).unwrap();
            if file_holds(&bytes, WORD) {
                places.push(format!("{id:?} {:.300}", format!("{o:?}")));
            }
        }
        assert!(places.is_empty(), "lists shared: {lists_shared}, still in:\n{}", places.join("\n"));
        assert!(!file_holds(&after, WORD));
        assert!(page_text(&docs, info.id, 0).unwrap().contains("KEEPTEXT"));
        let _ = std::fs::remove_file(path);
    }
}

/// The see-through mask of a picture shows its outline, and a shape can be
/// filled with a repeated tile holding words. Both go, also from shared lists.
#[test]
fn a_pictures_mask_and_a_tiled_fill_leave_the_file() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let one = "q 100 0 0 50 100 400 cm /Im Do Q\nq /Pattern cs /Tile scn 100 500 150 60 re f Q\n"
        .to_string()
        + &page_line(72, 700, "KEEPTEXT");
    let two = "q /Pattern cs /TileKeep scn 100 500 150 60 re f Q\n";
    let mut f = fixture(&[&one, two]);
    let d = &mut f.doc;
    let picture = |word: &str, mask: Option<ObjectId>| {
        let mut dict = dictionary! {
            "Type" => "XObject", "Subtype" => "Image", "Width" => 4, "Height" => 3,
            "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8,
        };
        if let Some(mask) = mask {
            dict.set("SMask", mask);
        }
        Stream::new(dict, word.as_bytes().to_vec())
    };
    let tile = |word: &str| {
        let dict = dictionary! {
            "Type" => "Pattern", "PatternType" => 1, "PaintType" => 1, "TilingType" => 1,
            "BBox" => rect(0, 0, 50, 20), "XStep" => 50, "YStep" => 20,
            "Resources" => dictionary! {},
        };
        Stream::new(dict, format!("0 0 20 10 re f\n%{word}\n").into_bytes())
    };
    let mask = d.add_object(picture("SECRETMASK12", None));
    let image = d.add_object(picture("SECRETIMAGE1", Some(mask)));
    let (gone, keep) = (d.add_object(tile("SECRETTILE")), d.add_object(tile("KEEPTILE")));
    let lists = d.add_object(dictionary! {
        "Font" => d.get_dictionary(f.page_ids[0]).unwrap().get(b"Resources").unwrap()
            .as_dict().unwrap().get(b"Font").unwrap().clone(),
        // The mask is also listed by itself.
        "XObject" => dictionary! { "Im" => image, "Mask" => mask },
        "Pattern" => dictionary! { "Tile" => gone, "TileKeep" => keep },
    });
    for p in &f.page_ids {
        d.get_dictionary_mut(*p).unwrap().set("Resources", lists);
    }
    let path = write_temp(f.doc, "mask-tile");
    let mut docs = HashMap::new();
    let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
    let mut second = render_page(&docs, info.id, 1, 300, false).unwrap().data_url;
    redact(pdfium, &mut docs, info.id, 0, BOX);
    assert_eq!(verify(&mut docs, info.id).still_stored, 0);
    save(pdfium, &mut docs, info.id, None);
    let after = std::fs::read(&path).unwrap();
    let left: Vec<_> = ["SECRETMASK12", "SECRETIMAGE1", "SECRETTILE"]
        .into_iter()
        .filter(|w| file_holds(&after, w))
        .collect();
    assert!(left.is_empty(), "still in the file: {left:?}");
    second = (second == render_page(&docs, info.id, 1, 300, false).unwrap().data_url).to_string();
    assert!(file_holds(&after, "KEEPTILE") && second == "true", "page 2 changed");
    let _ = std::fs::remove_file(path);
}

/// Reading text the check cannot read, or cannot tie to a page, has to keep
/// the report from saying "Verified".
#[test]
fn reading_text_that_cannot_be_judged_is_never_verified() {
    let _guard = lock();
    let Some(pdfium) = test_pdfium() else { return };
    let mut docs = HashMap::new();
    let mut check = |name: &str, form: &str, change: &dyn Fn(&mut Fixture)| {
        let mut f = fixture(&[&(page_line(72, 700, "KEEPTEXT") + "/Fm Do\n"), ""]);
        let form = f.doc.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject", "Subtype" => "Form", "BBox" => rect(0, 0, 100, 40),
            },
            form.as_bytes().to_vec(),
        ));
        let page = f.doc.get_dictionary_mut(f.page_ids[0]).unwrap();
        let lists = page.get_mut(b"Resources").unwrap().as_dict_mut().unwrap();
        lists.set("XObject", dictionary! { "Fm" => form });
        change(&mut f);
        let path = write_temp(f.doc, name);
        let info = open_doc(pdfium, &mut docs, &mut 1, path.clone(), None).unwrap();
        redact(pdfium, &mut docs, info.id, 0, BOX);
        let u = verify(&mut docs, info.id).unchecked;
        let _ = std::fs::remove_file(path);
        (u.unreadable_pages, u.descriptions)
    };
    let tag = |f: &mut Fixture, page: Option<ObjectId>| {
        let root = f.doc.new_object_id();
        let mut elem = dictionary! {
            "Type" => "StructElem", "S" => "Figure", "P" => root, "K" => 0, "T" => text("who"),
        };
        if let Some(page) = page {
            elem.set("Pg", page);
        }
        let elem = f.doc.add_object(elem);
        f.doc.objects.insert(root, dictionary! { "Type" => "StructTreeRoot", "K" => elem }.into());
        f.doc.catalog_mut().unwrap().set("StructTreeRoot", root);
    };
    let fine = "/Span <</Lang (en)>> BDC 0 0 10 10 re f EMC";
    assert_eq!(check("judge-fine", fine, &|_| {}), (vec![], 0));
    let cut_off = "/Span <</ActualText (SECRET BDC 0 0 10 10 re f EMC";
    assert_eq!(check("judge-cut-off", cut_off, &|_| {}), (vec![0], 0));
    assert_eq!(check("judge-page-2", fine, &|f| tag(f, Some(f.page_ids[1]))), (vec![], 0));
    assert_eq!(check("judge-no-page", fine, &|f| tag(f, None)), (vec![], 1));
    // Points at something that is not a page of this file.
    assert_eq!(check("judge-lost-page", fine, &|f| tag(f, Some(f.pages_id))), (vec![], 1));
}
