//! The part of redaction that page objects don't cover: notes, links, form
//! fields and their values. They are drawn over the page from their own objects,
//! so deleting page content leaves every one of them readable in the file.
//!
//! Works on plain (decrypted) bytes via lopdf. Two jobs: `scrub` takes out what
//! touches a redaction box, `inspect` reads the result back and says what is
//! still there and what it had no way to judge.
//!
//! When in doubt this removes too much rather than too little: a field that is
//! also shown on another page loses its value there too, because both places
//! show the same stored value.

use std::collections::{BTreeMap, HashSet};

use lopdf::{Dictionary, Document, Object, ObjectId};

/// left, bottom, right, top in page space.
pub type Area = (f32, f32, f32, f32);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removed {
    /// Notes, highlights, drawings, stamps, attached-file icons.
    pub notes: u32,
    pub links: u32,
    pub fields: u32,
}

#[derive(Default, Debug)]
pub struct Findings {
    /// (page index, kind) of every annotation still touching a box.
    pub leftover: Vec<(u16, &'static str)>,
    /// Annotations on redacted pages with no readable position.
    pub unplaced: u32,
    /// Alternative texts tied to redacted pages. They describe content in words
    /// but have no position, so nothing can say whether they give it away.
    pub descriptions: u32,
}

pub fn overlap(a: Area, b: Area) -> bool {
    a.0 < b.2 && b.0 < a.2 && a.1 < b.3 && b.1 < a.3
}

// ---- reading ----

fn deref<'a>(doc: &'a Document, o: &'a Object) -> Option<&'a Object> {
    doc.dereference(o).ok().map(|(_, o)| o)
}

fn get<'a>(doc: &'a Document, d: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
    deref(doc, d.get(key).ok()?)
}

fn reference(d: &Dictionary, key: &[u8]) -> Option<ObjectId> {
    d.get(key).ok()?.as_reference().ok()
}

fn name<'a>(doc: &'a Document, d: &'a Dictionary, key: &[u8]) -> &'a [u8] {
    get(doc, d, key).and_then(|o| o.as_name().ok()).unwrap_or(b"")
}

fn numbers(doc: &Document, d: &Dictionary, key: &[u8]) -> Vec<f32> {
    let Some(Object::Array(a)) = get(doc, d, key) else { return Vec::new() };
    a.iter().filter_map(|o| deref(doc, o)?.as_float().ok()).collect()
}

/// Smallest area holding every x,y pair.
fn bounds(points: &[f32]) -> Area {
    points.chunks_exact(2).fold((f32::MAX, f32::MAX, f32::MIN, f32::MIN), |a, p| {
        (a.0.min(p[0]), a.1.min(p[1]), a.2.max(p[0]), a.3.max(p[1]))
    })
}

/// Everywhere an annotation sits: its /Rect, plus each /QuadPoints quad (a
/// highlight or link over several lines). None when it has no readable /Rect.
fn areas(doc: &Document, annot: &Dictionary) -> Option<Vec<Area>> {
    let rect = numbers(doc, annot, b"Rect");
    if rect.len() != 4 {
        return None;
    }
    let quads = numbers(doc, annot, b"QuadPoints");
    Some(std::iter::once(bounds(&rect)).chain(quads.chunks_exact(8).map(bounds)).collect())
}

fn touches(doc: &Document, annot: &Dictionary, boxes: &[Area]) -> Option<bool> {
    Some(areas(doc, annot)?.iter().any(|&a| boxes.iter().any(|&b| overlap(a, b))))
}

fn page_id(doc: &Document, index: u16, page_count: usize) -> Result<ObjectId, String> {
    let pages = doc.get_pages();
    if pages.len() != page_count {
        return Err("This file's page list is damaged, so its notes and form fields can't be matched to a page".into());
    }
    pages.get(&(index as u32 + 1)).copied().ok_or(format!("Page {index} not found"))
}

fn load(bytes: &[u8]) -> Result<Document, String> {
    let doc = Document::load_mem(bytes)
        .map_err(|e| format!("Could not read this file's notes and form fields: {e}"))?;
    if doc.is_encrypted() {
        return Err("Could not read this file's notes and form fields: it is encrypted".into());
    }
    Ok(doc)
}

// ---- removing ----

/// The page's annotations as object ids. Ones written inline in the list are
/// first made objects of their own, so everything after this has one shape.
fn annotation_ids(doc: &mut Document, page: ObjectId) -> Vec<ObjectId> {
    let Ok(dict) = doc.get_dictionary(page) else { return Vec::new() };
    let Some(Object::Array(list)) = get(doc, dict, b"Annots") else { return Vec::new() };
    let mut list = list.clone();
    let mut ids = Vec::new();
    for item in &mut list {
        if matches!(item, Object::Dictionary(_)) {
            let inline = std::mem::replace(item, Object::Null);
            *item = doc.add_object(inline).into();
        }
        if let Ok((Some(id), Object::Dictionary(_))) = doc.dereference(item) {
            ids.push(id);
        }
    }
    if let Ok(dict) = doc.get_dictionary_mut(page) {
        dict.set("Annots", list);
    }
    ids
}

/// `start` and its /Parent chain, nearest first.
fn ancestry(doc: &Document, start: ObjectId) -> Vec<ObjectId> {
    let mut chain = vec![start];
    while let Some(up) =
        doc.get_dictionary(chain[chain.len() - 1]).ok().and_then(|d| reference(d, b"Parent"))
    {
        if chain.contains(&up) || doc.get_dictionary(up).is_err() {
            break;
        }
        chain.push(up);
    }
    chain
}

fn kids(doc: &Document, id: ObjectId) -> Vec<ObjectId> {
    let Ok(d) = doc.get_dictionary(id) else { return Vec::new() };
    let Some(Object::Array(a)) = get(doc, d, b"Kids") else { return Vec::new() };
    a.iter().filter_map(|o| o.as_reference().ok()).collect()
}

/// Forget the value of the field `widget` belongs to, wherever it is stored,
/// and mark the field itself for removal once nothing shows it any more.
fn clear_field(doc: &mut Document, widget: ObjectId, gone: &mut HashSet<ObjectId>) {
    let chain = ancestry(doc, widget);
    // The field is the nearest level with a name; below it are its widgets.
    let at = chain
        .iter()
        .position(|&id| doc.get_dictionary(id).is_ok_and(|d| d.has(b"T")))
        .unwrap_or(chain.len() - 1);
    let button = chain
        .iter()
        .filter_map(|&id| doc.get_dictionary(id).ok())
        .any(|d| name(doc, d, b"FT") == b"Btn");
    let others: Vec<ObjectId> =
        kids(doc, chain[at]).into_iter().filter(|id| !gone.contains(id)).collect();

    for &id in chain.iter().chain(&others) {
        if let Ok(d) = doc.get_dictionary_mut(id) {
            for key in [b"V".as_slice(), b"DV", b"RV", b"I"] {
                d.remove(key);
            }
        }
    }
    for &id in &others {
        if let Ok(d) = doc.get_dictionary_mut(id) {
            if button {
                d.set("AS", "Off");
            } else {
                d.remove(b"AP"); // a drawing of the value just removed
            }
        }
    }
    for &id in &chain[at..] {
        if !kids(doc, id).iter().all(|k| gone.contains(k)) {
            break;
        }
        gone.insert(id);
    }
}

/// Tagged PDFs describe an annotation in words on the element pointing at it.
fn clear_descriptions(doc: &mut Document, gone: &mut HashSet<ObjectId>) {
    let points_at_gone = |doc: &Document, o: &Object| {
        deref(doc, o)
            .and_then(|o| o.as_dict().ok())
            .and_then(|d| reference(d, b"Obj"))
            .is_some_and(|id| gone.contains(&id))
    };
    let mut described = Vec::new();
    let mut pointers = Vec::new();
    for (&id, object) in &doc.objects {
        let Ok(d) = object.as_dict() else { continue };
        if points_at_gone(doc, object) {
            pointers.push(id);
        }
        let hit = match get(doc, d, b"K") {
            Some(Object::Array(a)) => a.iter().any(|o| points_at_gone(doc, o)),
            Some(o) => points_at_gone(doc, o),
            None => false,
        };
        if hit {
            described.push(id);
        }
    }
    for id in described {
        if let Ok(d) = doc.get_dictionary_mut(id) {
            for key in [b"Alt".as_slice(), b"ActualText", b"E", b"T"] {
                d.remove(key);
            }
        }
    }
    gone.extend(pointers);
}

/// Drop every mention of the removed objects, in one walk over the document.
fn drop_mentions(o: &mut Object, gone: &HashSet<ObjectId>) {
    let dead = |o: &Object| match o {
        Object::Reference(id) => gone.contains(id),
        Object::Dictionary(d) => reference(d, b"Obj").is_some_and(|id| gone.contains(&id)),
        _ => false,
    };
    let clean = |d: &mut Dictionary| {
        let keys: Vec<Vec<u8>> =
            d.iter().filter(|(_, v)| dead(v)).map(|(k, _)| k.clone()).collect();
        for k in keys {
            d.remove(&k);
        }
        for (_, v) in d.iter_mut() {
            drop_mentions(v, gone);
        }
    };
    match o {
        Object::Array(a) => {
            a.retain(|o| !dead(o));
            a.iter_mut().for_each(|o| drop_mentions(o, gone));
        }
        Object::Dictionary(d) => clean(d),
        Object::Stream(s) => clean(&mut s.dict),
        _ => {}
    }
}

/// Remove every object nothing points at. Deleted content otherwise stays in
/// the file, invisible but readable.
fn sweep(doc: &mut Document) {
    fn references(o: &Object, out: &mut Vec<ObjectId>) {
        match o {
            Object::Reference(id) => out.push(*id),
            Object::Array(a) => a.iter().for_each(|o| references(o, out)),
            Object::Dictionary(d) => d.iter().for_each(|(_, o)| references(o, out)),
            Object::Stream(s) => s.dict.iter().for_each(|(_, o)| references(o, out)),
            _ => {}
        }
    }
    let mut todo = Vec::new();
    doc.trailer.iter().for_each(|(_, o)| references(o, &mut todo));
    let mut live = HashSet::new();
    while let Some(id) = todo.pop() {
        if live.insert(id) {
            if let Some(o) = doc.objects.get(&id) {
                references(o, &mut todo);
            }
        }
    }
    doc.objects.retain(|id, _| live.contains(id));
}

/// Remove the notes, links and form fields touching `boxes` on one page, with
/// everything that repeats their text: pop-ups, replies, field values, drawn
/// appearances, tagged descriptions and the XFA copy of the form.
pub fn scrub(
    bytes: &[u8],
    page: u16,
    page_count: usize,
    boxes: &[Area],
) -> Result<(Vec<u8>, Removed), String> {
    let mut doc = load(bytes)?;
    let page = page_id(&doc, page, page_count)?;
    let annots = annotation_ids(&mut doc, page);

    let mut gone: HashSet<ObjectId> = HashSet::new();
    for &id in &annots {
        if doc.get_dictionary(id).ok().and_then(|d| touches(&doc, d, boxes)) == Some(true) {
            gone.insert(id);
        }
    }
    // A note, its pop-up window and its replies carry the same conversation.
    loop {
        let before = gone.len();
        for &id in &annots {
            let Ok(d) = doc.get_dictionary(id) else { continue };
            let popup = name(&doc, d, b"Subtype") == b"Popup";
            let owner = reference(d, if popup { b"Parent" } else { b"IRT" });
            if owner.is_some_and(|o| gone.contains(&o)) {
                gone.insert(id);
            }
            if gone.contains(&id) {
                gone.extend(reference(d, b"Popup"));
                if popup {
                    gone.extend(owner);
                }
            }
        }
        if gone.len() == before {
            break;
        }
    }

    let mut removed = Removed::default();
    let mut widgets = Vec::new();
    for &id in annots.iter().filter(|id| gone.contains(id)) {
        let Ok(d) = doc.get_dictionary(id) else { continue };
        match name(&doc, d, b"Subtype") {
            b"Link" => removed.links += 1,
            b"Popup" => {}
            b"Widget" => widgets.push(id),
            _ => removed.notes += 1,
        }
    }
    removed.fields = widgets.len() as u32;
    for id in widgets {
        clear_field(&mut doc, id, &mut gone);
    }

    // XFA is a second copy of the whole form, labels and values included, and
    // viewers that support it show that copy instead of the page.
    if let Ok(root) = doc.trailer.get(b"Root").and_then(|o| o.as_reference()) {
        let form = doc.get_dictionary(root).ok().and_then(|c| reference(c, b"AcroForm"));
        if let Some(form) = form.and_then(|id| doc.get_dictionary_mut(id).ok()) {
            form.remove(b"XFA");
        }
        if let Ok(catalog) = doc.get_dictionary_mut(root) {
            catalog.remove(b"NeedsRendering");
            if let Ok(form) = catalog.get_mut(b"AcroForm").and_then(|o| o.as_dict_mut()) {
                form.remove(b"XFA");
            }
        }
    }

    clear_descriptions(&mut doc, &mut gone);
    for object in doc.objects.values_mut() {
        drop_mentions(object, &gone);
    }
    doc.objects.retain(|id, _| !gone.contains(id));
    sweep(&mut doc);

    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|e| format!("Could not rewrite the file: {e}"))?;
    Ok((out, removed))
}

// ---- checking ----

/// Read a redacted file back: `boxes` per page index, in page space.
pub fn inspect(
    bytes: &[u8],
    page_count: usize,
    boxes: &BTreeMap<u16, Vec<Area>>,
) -> Result<Findings, String> {
    let doc = load(bytes)?;
    let mut found = Findings::default();
    let mut pages = HashSet::new();
    for (&index, boxes) in boxes {
        let page = page_id(&doc, index, page_count)?;
        pages.insert(page);
        let dict = doc.get_dictionary(page).map_err(|e| format!("Page {index}: {e}"))?;
        if !dict.has(b"Annots") {
            continue;
        }
        let Some(Object::Array(list)) = get(&doc, dict, b"Annots") else {
            found.unplaced += 1;
            continue;
        };
        for item in list {
            let annot = deref(&doc, item).and_then(|o| o.as_dict().ok());
            match annot.and_then(|a| touches(&doc, a, boxes)) {
                Some(false) => {}
                Some(true) => {
                    let kind = match annot.map(|a| name(&doc, a, b"Subtype")) {
                        Some(b"Link") => "link",
                        Some(b"Widget") => "form field",
                        _ => "note or mark",
                    };
                    found.leftover.push((index, kind));
                }
                None => found.unplaced += 1,
            }
        }
    }
    found.descriptions = count_descriptions(&doc, &pages);
    Ok(found)
}

/// Structure elements with words of their own that belong to one of `pages`,
/// or to no page we can work out.
fn count_descriptions(doc: &Document, pages: &HashSet<ObjectId>) -> u32 {
    let Some(tree) = doc.catalog().ok().and_then(|c| get(doc, c, b"StructTreeRoot")) else {
        return 0;
    };
    let mut count = 0;
    let mut seen = HashSet::new();
    let mut todo: Vec<(&Object, Option<ObjectId>)> = vec![(tree, None)];
    while let Some((object, page)) = todo.pop() {
        if let Object::Reference(id) = object {
            if !seen.insert(*id) {
                continue;
            }
        }
        match deref(doc, object) {
            Some(Object::Array(a)) => todo.extend(a.iter().map(|o| (o, page))),
            Some(Object::Dictionary(d)) => {
                let kid_page = match get(doc, d, b"K") {
                    Some(Object::Array(a)) => a.iter().find_map(|o| {
                        reference(deref(doc, o)?.as_dict().ok()?, b"Pg")
                    }),
                    Some(Object::Dictionary(k)) => reference(k, b"Pg"),
                    _ => None,
                };
                let page = reference(d, b"Pg").or(page);
                let words = [b"Alt".as_slice(), b"ActualText", b"E"].iter().any(|k| {
                    get(doc, d, k).and_then(|o| o.as_str().ok()).is_some_and(|s| !s.is_empty())
                });
                if words && page.or(kid_page).is_none_or(|p| pages.contains(&p)) {
                    count += 1;
                }
                todo.extend(d.get(b"K").ok().map(|k| (k, page)));
            }
            _ => {}
        }
    }
    count
}
