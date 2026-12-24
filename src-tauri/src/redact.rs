//! The part of redaction that deleting page objects doesn't cover. Notes, links
//! and form fields are drawn over the page from their own objects, and a picture
//! or form (a reusable block of content) taken off a page stays in the file as
//! long as any list still names it.
//!
//! Works on plain (decrypted) bytes via lopdf. Three jobs: `scrub` takes out
//! what touches a redaction box, `clean_up` erases what the page no longer
//! paints, `inspect` reads the result back and says what is still there and
//! what it had no way to judge.
//!
//! When in doubt this removes too much rather than too little: a field that is
//! also shown on another page loses its value there too, because both places
//! show the same stored value.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use lopdf::{Dictionary, Document, Object, ObjectId, Stream};
use sha2::{Digest, Sha256};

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
    /// Pages with drawing instructions that could not be read, so what they
    /// show is not known.
    pub unreadable: BTreeSet<u16>,
    /// Pages that still show a picture or form a redaction removed elsewhere.
    pub still_shown: BTreeSet<u16>,
    /// Removed pictures and forms, previews and private program data that no
    /// page shows but the file still holds.
    pub still_stored: u32,
}

/// Recognises a removed picture or form by its data, wherever it turns up.
pub type Mark = [u8; 32];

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

fn page_ids(doc: &Document, page_count: usize) -> Result<Vec<ObjectId>, String> {
    let pages = doc.get_pages();
    if pages.len() != page_count {
        return Err("This file's page list is damaged, so its notes and form fields can't be matched to a page".into());
    }
    Ok(pages.into_values().collect())
}

fn page_id(doc: &Document, index: u16, page_count: usize) -> Result<ObjectId, String> {
    page_ids(doc, page_count)?.get(index as usize).copied().ok_or(format!("Page {index} not found"))
}

fn load(bytes: &[u8]) -> Result<Document, String> {
    let doc = Document::load_mem(bytes)
        .map_err(|e| format!("Could not read this file's notes and form fields: {e}"))?;
    if doc.is_encrypted() {
        return Err("Could not read this file's notes and form fields: it is encrypted".into());
    }
    Ok(doc)
}

fn store(mut doc: Document) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|e| format!("Could not rewrite the file: {e}"))?;
    Ok(out)
}

// ---- what the pages paint ----

/// The resource lists drawing instructions pick from by name.
const LISTS: [&[u8]; 7] =
    [b"XObject", b"Pattern", b"Properties", b"Font", b"ExtGState", b"Shading", b"ColorSpace"];

/// Where a dictionary sits: the object holding it, and the keys leading to it.
type Spot = (ObjectId, Vec<Vec<u8>>);

/// A dictionary of resource lists and where it sits, if there is one.
type Resources<'a> = Option<(Spot, &'a Dictionary)>;

/// The dictionary under `key`, and where it really sits when shared.
fn child<'a>(doc: &'a Document, at: &Spot, d: &'a Dictionary, key: &[u8]) -> Resources<'a> {
    let (id, value) = doc.dereference(d.get(key).ok()?).ok()?;
    let spot = match id {
        Some(id) => (id, Vec::new()),
        None => (at.0, at.1.iter().cloned().chain([key.to_vec()]).collect()),
    };
    Some((spot, value.as_dict().ok()?))
}

fn dict_at<'a>(doc: &'a mut Document, (id, path): &Spot) -> Option<&'a mut Dictionary> {
    let mut d = match doc.objects.get_mut(id)? {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &mut s.dict,
        _ => return None,
    };
    for key in path {
        d = d.get_mut(key).ok()?.as_dict_mut().ok()?;
    }
    Some(d)
}

/// A stream's instructions, or None unless every byte of them could be read:
/// lopdf itself returns whatever it got when compressed data is damaged.
fn instructions(s: &Stream) -> Option<Vec<u8>> {
    if s.dict.has(b"Filter") && !s.content.is_empty() {
        let filters = s.filters().ok()?;
        let parms = s.dict.get(b"DecodeParms");
        if !matches!(parms, Err(_) | Ok(Object::Null | Object::Dictionary(_))) {
            return None;
        }
        if filters.first() == Some(&b"FlateDecode".as_slice()) && !unpacks_fully(&s.content) {
            return None;
        }
    }
    s.get_plain_content().ok()
}

fn unpacks_fully(packed: &[u8]) -> bool {
    let mut z = flate2::Decompress::new(true);
    let mut out = [0; 32 * 1024];
    loop {
        let before = (z.total_in(), z.total_out());
        match z.decompress(&packed[before.0 as usize..], &mut out, flate2::FlushDecompress::None) {
            Ok(flate2::Status::StreamEnd) => return true,
            Ok(_) if (z.total_in(), z.total_out()) != before => {}
            _ => return false,
        }
    }
}

/// Every /Name in drawing instructions, and how often. Deliberately naive: a
/// name inside text or picture data counts too, so this never misses a use.
fn names(bytes: &[u8]) -> HashMap<Vec<u8>, u32> {
    let mut found = HashMap::new();
    for part in bytes.split(|&b| b == b'/').skip(1) {
        let end = part
            .iter()
            .position(|b| b.is_ascii_whitespace() || b"\0()<>[]{}%".contains(b))
            .unwrap_or(part.len());
        let mut name = Vec::new();
        let mut i = 0;
        while i < end {
            let code = if part[i] == b'#' { part.get(i + 1..i + 3) } else { None };
            let code = code
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            name.push(code.unwrap_or(part[i]));
            i += if code.is_some() { 3 } else { 1 };
        }
        *found.entry(name).or_default() += 1;
    }
    found
}

/// Follows the drawing instructions of pages down to everything they show.
struct Painted<'a> {
    doc: &'a Document,
    /// Per resource list, the names something uses.
    used: HashMap<Spot, HashSet<Vec<u8>>>,
    /// Pictures, forms and patterns, with the pages showing them.
    shown: BTreeMap<ObjectId, BTreeSet<u16>>,
    unreadable: BTreeSet<u16>,
    seen: HashSet<(ObjectId, Option<Spot>, u16)>,
}

impl<'a> Painted<'a> {
    fn new(doc: &'a Document) -> Self {
        Self {
            doc,
            used: HashMap::new(),
            shown: BTreeMap::new(),
            unreadable: BTreeSet::new(),
            seen: HashSet::new(),
        }
    }

    fn all(doc: &'a Document, pages: &[ObjectId]) -> Self {
        let mut painted = Self::new(doc);
        for (index, &id) in pages.iter().enumerate() {
            painted.page(index as u16, id);
        }
        // Form fields name their font in their own text, not on a page.
        let fonts = (|| {
            let root = doc.trailer.get(b"Root").and_then(|o| o.as_reference()).ok()?;
            let (at, form) =
                child(doc, &(root, Vec::new()), doc.get_dictionary(root).ok()?, b"AcroForm")?;
            let (at, defaults) = child(doc, &at, form, b"DR")?;
            child(doc, &at, defaults, b"Font")
        })();
        if let Some((spot, fonts)) = fonts {
            painted.used.entry(spot).or_default().extend(fonts.iter().map(|(k, _)| k.clone()));
        }
        painted
    }

    /// Returns the pictures and forms the page itself paints, once per use.
    fn page(&mut self, index: u16, id: ObjectId) -> Vec<ObjectId> {
        let doc = self.doc;
        let Ok(page) = doc.get_dictionary(id) else {
            self.unreadable.insert(index);
            return Vec::new();
        };
        let resources = page_resources(doc, id);
        let parts: Vec<&Object> = match page.get(b"Contents") {
            Err(_) => Vec::new(),
            Ok(contents) => match deref(doc, contents) {
                Some(Object::Array(parts)) => parts.iter().collect(),
                Some(Object::Null) => Vec::new(),
                _ => vec![contents],
            },
        };
        let body: Option<Vec<Vec<u8>>> = parts
            .into_iter()
            .map(|o| instructions(deref(doc, o)?.as_stream().ok()?))
            .collect();
        let body = body.map(|parts| parts.join(&b'\n'));
        let uses = body.as_deref().map(names).unwrap_or_default();
        self.follow(body, &resources, index);

        if let Some(Object::Array(annots)) = get(doc, page, b"Annots") {
            for annot in annots {
                let Some(Object::Dictionary(annot)) = deref(doc, annot) else { continue };
                let Some(Object::Dictionary(looks)) = get(doc, annot, b"AP") else { continue };
                for (_, look) in looks.iter() {
                    if let Some(Object::Dictionary(states)) = deref(doc, look) {
                        states.iter().for_each(|(_, o)| self.show(o, &resources, index));
                    } else {
                        self.show(look, &resources, index);
                    }
                }
            }
        }

        let mut painted = Vec::new();
        if let Some((_, list)) = resources.and_then(|(at, d)| child(doc, &at, d, b"XObject")) {
            for (name, o) in list.iter() {
                if let (Some(id), Some(&n)) = (reference_to(doc, o), uses.get(name)) {
                    painted.extend(std::iter::repeat_n(id, n as usize));
                }
            }
        }
        painted
    }

    /// Unreadable instructions count as using everything within their reach.
    fn follow(&mut self, body: Option<Vec<u8>>, resources: &Resources<'a>, page: u16) {
        let names = body.as_deref().map(names);
        if names.is_none() {
            self.unreadable.insert(page);
        }
        let Some((at, dict)) = resources else { return };
        for list in LISTS {
            let Some((spot, entries)) = child(self.doc, at, dict, list) else { continue };
            self.used.entry(spot.clone()).or_default();
            for (name, value) in entries.iter() {
                if names.as_ref().is_some_and(|n| !n.contains_key(name)) {
                    continue;
                }
                self.used.entry(spot.clone()).or_default().insert(name.clone());
                match list {
                    b"XObject" | b"Pattern" => self.show(value, resources, page),
                    b"Font" => self.font(value, resources, page),
                    b"ExtGState" => {
                        let mask = deref(self.doc, value)
                            .and_then(|o| get(self.doc, o.as_dict().ok()?, b"SMask"))
                            .and_then(|o| o.as_dict().ok()?.get(b"G").ok());
                        if let Some(mask) = mask {
                            self.show(mask, resources, page);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Type 3 fonts draw each letter with instructions of their own.
    fn font(&mut self, font: &'a Object, resources: &Resources<'a>, page: u16) {
        let Ok((id, Object::Dictionary(d))) = self.doc.dereference(font) else { return };
        let Some(Object::Dictionary(letters)) = get(self.doc, d, b"CharProcs") else { return };
        let own = id.and_then(|id| child(self.doc, &(id, Vec::new()), d, b"Resources"));
        let resources = if own.is_some() { &own } else { resources };
        for (_, letter) in letters.iter() {
            let Ok((Some(id), Object::Stream(s))) = self.doc.dereference(letter) else { continue };
            if self.seen.insert((id, resources.as_ref().map(|r| r.0.clone()), page)) {
                self.follow(instructions(s), resources, page);
            }
        }
    }

    fn show(&mut self, object: &'a Object, resources: &Resources<'a>, page: u16) {
        if let Ok((Some(id), Object::Stream(s))) = self.doc.dereference(object) {
            self.stream(id, s, resources, page);
        }
    }

    /// A picture, form or tiling pattern being shown.
    fn stream(&mut self, id: ObjectId, s: &'a Stream, resources: &Resources<'a>, page: u16) {
        self.shown.entry(id).or_default().insert(page);
        if !self.seen.insert((id, resources.as_ref().map(|r| r.0.clone()), page)) {
            return;
        }
        if name(self.doc, &s.dict, b"Subtype") == b"Image" {
            for mask in [b"SMask".as_slice(), b"Mask"] {
                if let Ok(mask) = s.dict.get(mask) {
                    self.show(mask, resources, page);
                }
            }
            return;
        }
        let own = child(self.doc, &(id, Vec::new()), &s.dict, b"Resources");
        self.follow(instructions(s), if own.is_some() { &own } else { resources }, page);
    }
}

/// The page's own resource lists, or the ones it inherits.
fn page_resources(doc: &Document, page: ObjectId) -> Resources<'_> {
    ancestry(doc, page).into_iter().find_map(|id| {
        child(doc, &(id, Vec::new()), doc.get_dictionary(id).ok()?, b"Resources")
    })
}

fn reference_to(doc: &Document, o: &Object) -> Option<ObjectId> {
    doc.dereference(o).ok()?.0
}

/// Marks of the streams in one document. Two forms that only say "draw picture
/// 1" differ by their pictures, so a form's mark takes in what it paints.
#[derive(Default)]
struct Marks(HashMap<ObjectId, Option<Mark>>);

impl Marks {
    /// None for a stream with nothing in it.
    fn of(&mut self, doc: &Document, id: ObjectId) -> Option<Mark> {
        if let Some(&known) = self.0.get(&id) {
            return known;
        }
        self.0.insert(id, None); // a form that paints itself ends here
        let s = doc.objects.get(&id)?.as_stream().ok()?;
        let body = s.get_plain_content().unwrap_or_else(|_| s.content.clone());
        if body.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(&body);
        if name(doc, &s.dict, b"Subtype") == b"Form" {
            let uses = names(&body);
            let lists = get(doc, &s.dict, b"Resources").and_then(|o| o.as_dict().ok());
            if let Some(Object::Dictionary(list)) = lists.and_then(|d| get(doc, d, b"XObject")) {
                let mut painted: Vec<_> =
                    list.iter().filter(|(name, _)| uses.contains_key(*name)).collect();
                painted.sort_by_key(|(name, _)| *name);
                for (_, o) in painted {
                    let inner = reference_to(doc, o).and_then(|id| self.of(doc, id));
                    hash.update(inner.unwrap_or_default());
                }
            }
        }
        let mark = Some(hash.finalize().into());
        self.0.insert(id, mark);
        mark
    }

    fn all(&mut self, doc: &Document, ids: impl IntoIterator<Item = ObjectId>) -> Vec<Mark> {
        ids.into_iter().filter_map(|id| self.of(doc, id)).collect()
    }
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

/// Copies of page content kept beside the page: its preview picture, and the
/// private data of the program that made the file.
const COPIES: [&[u8]; 2] = [b"Thumb", b"PieceInfo"];

/// Remove the notes, links and form fields touching `boxes` on one page, with
/// everything that repeats their text: pop-ups, replies, field values, drawn
/// appearances, tagged descriptions and the XFA copy of the form. The page's
/// preview picture and private program data go too.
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
            catalog.remove(b"PieceInfo");
            if let Ok(form) = catalog.get_mut(b"AcroForm").and_then(|o| o.as_dict_mut()) {
                form.remove(b"XFA");
            }
        }
    }

    if let Ok(page) = doc.get_dictionary_mut(page) {
        for key in COPIES {
            page.remove(key);
        }
    }

    clear_descriptions(&mut doc, &mut gone);
    for object in doc.objects.values_mut() {
        drop_mentions(object, &gone);
    }
    doc.objects.retain(|id, _| !gone.contains(id));
    sweep(&mut doc);
    Ok((store(doc)?, removed))
}

/// Erase what redacting `page` took off it. Pages often share or inherit one
/// resource list, and whatever such a list names stays in the file. Returns the
/// new file and the marks of what was removed, so it can be looked for later.
/// Whatever a page still paints is kept; `inspect` reports it.
pub fn clean_up(
    before: &[u8],
    after: &[u8],
    page: u16,
    page_count: usize,
) -> Result<(Vec<u8>, HashSet<Mark>), String> {
    let was = load(before)?;
    let was_page = page_id(&was, page, page_count)?;
    let mut then = Painted::new(&was);
    let painted_then = then.page(page, was_page);

    let mut doc = load(after)?;
    let pages = page_ids(&doc, page_count)?;
    let now = Painted::all(&doc, &pages);
    let painted_now = Painted::new(&doc).page(page, pages[page as usize]);

    // Removed: what the page paints fewer times than before, with everything
    // inside it, and whatever else it no longer shows at all.
    let (mut marks_then, mut marks) = (Marks::default(), Marks::default());
    let mut unmatched = marks.all(&doc, painted_now);
    let resources = page_resources(&was, was_page);
    let mut fewer = Painted::new(&was);
    for id in painted_then {
        let Some(mark) = marks_then.of(&was, id) else { continue };
        if let Some(i) = unmatched.iter().position(|m| *m == mark) {
            unmatched.swap_remove(i);
        } else if let Some(Object::Stream(s)) = was.objects.get(&id) {
            fewer.stream(id, s, &resources, page);
        }
    }
    let on_page = now.shown.iter().filter(|(_, pages)| pages.contains(&page)).map(|(&id, _)| id);
    let on_page: HashSet<Mark> = marks.all(&doc, on_page).into_iter().collect();
    let mut erased: HashSet<Mark> =
        marks_then.all(&was, then.shown.into_keys()).into_iter().collect();
    erased.retain(|mark| !on_page.contains(mark));
    erased.extend(marks_then.all(&was, fewer.shown.into_keys()));

    let gone: HashSet<ObjectId> = doc
        .objects
        .keys()
        .copied()
        .filter(|id| !now.shown.contains_key(id))
        .filter(|&id| marks.of(&doc, id).is_some_and(|mark| erased.contains(&mark)))
        .collect();
    let mentioned: HashSet<Vec<u8>> = then.used.into_values().flatten().collect();
    let used = now.used;
    for (spot, used) in &used {
        let Some(list) = dict_at(&mut doc, spot) else { continue };
        let unused: Vec<Vec<u8>> = list
            .iter()
            .map(|(name, _)| name.clone())
            .filter(|name| mentioned.contains(name) && !used.contains(name))
            .collect();
        for name in unused {
            list.remove(&name);
        }
    }
    for object in doc.objects.values_mut() {
        drop_mentions(object, &gone);
    }
    doc.objects.retain(|id, _| !gone.contains(id));
    sweep(&mut doc);
    Ok((store(doc)?, erased))
}

// ---- checking ----

/// Read a redacted file back: `boxes` per page index, in page space, and the
/// marks of what `clean_up` removed.
pub fn inspect(
    bytes: &[u8],
    page_count: usize,
    boxes: &BTreeMap<u16, Vec<Area>>,
    erased: &HashSet<Mark>,
) -> Result<Findings, String> {
    let doc = load(bytes)?;
    let mut found = Findings::default();

    let painted = Painted::all(&doc, &page_ids(&doc, page_count)?);
    found.unreadable = painted.unreadable;
    if !erased.is_empty() {
        let mut marks = Marks::default();
        for &id in doc.objects.keys() {
            if marks.of(&doc, id).is_some_and(|mark| erased.contains(&mark)) {
                match painted.shown.get(&id) {
                    Some(pages) => found.still_shown.extend(pages),
                    None => found.still_stored += 1,
                }
            }
        }
    }
    if doc.catalog().is_ok_and(|c| c.has(b"PieceInfo")) {
        found.still_stored += 1;
    }

    let mut pages = HashSet::new();
    for (&index, boxes) in boxes {
        let page = page_id(&doc, index, page_count)?;
        pages.insert(page);
        let dict = doc.get_dictionary(page).map_err(|e| format!("Page {index}: {e}"))?;
        found.still_stored += COPIES.iter().filter(|key| dict.has(key)).count() as u32;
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
