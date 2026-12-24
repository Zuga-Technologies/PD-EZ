//! PAdES B-B digital signing.
//!
//! Produces a cryptographically valid PKCS#7/CMS *detached* signature
//! (`SubFilter /adbe.pkcs7.detached`) embedded in the PDF, signed with an RSA
//! key loaded from a PKCS#12 (`.pfx` / `.p12`) file. Fully offline: no
//! timestamp authority and no revocation lookup — those are the optional,
//! user-initiated online upgrades (see the network policy). The self-asserted
//! signing time goes in the signature dictionary `/M` entry.
//!
//! Layout: add an (invisible) signature field to the document, serialize it
//! with a zero-filled `/Contents` gap and a fixed-width `/ByteRange`
//! placeholder, then patch the byte range, SHA-256 everything *except* the gap,
//! sign that hash, and splice the DER back into the gap. This is the standard
//! two-region signing layout every PDF validator expects. Because both the
//! `/ByteRange` patch and the `/Contents` fill preserve their exact byte
//! length, neither ever shifts the other or the total file length.

use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use der::{Decode, Encode};
use lopdf::{Dictionary, Document, Object, ObjectId, StringFormat};
use p12_keystore::KeyStore;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

/// id-data (RFC 5652 §4).
const OID_ID_DATA: &str = "1.2.840.113549.1.7.1";
/// id-sha256.
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";

/// Bytes reserved for the `/Contents` gap. The hex string holds twice this
/// many characters — ample for an RSA-2048/4096 signature plus a cert chain.
const CONTENTS_RESERVE: usize = 16384;

pub struct SignParams {
    pub reason: String,
    pub name: String,
    pub location: String,
}

/// Sign `pdf` with a PKCS#12 file identity and return the signed bytes.
pub fn sign_pdf(
    pdf: Vec<u8>,
    pfx: &[u8],
    password: &str,
    params: &SignParams,
) -> Result<Vec<u8>, String> {
    // ---- private key + certificate chain from the PKCS#12 ----
    let store = KeyStore::from_pkcs12(pfx, password)
        .map_err(|_| "Could not open the .pfx — wrong password or unsupported file".to_string())?;
    let (_, chain) = store.private_key_chain().ok_or("The .pfx has no private key")?;
    let signing_key = load_rsa_key(chain.key())?;
    let chain_der: Vec<Vec<u8>> = chain.chain().iter().map(|c| c.as_der().to_vec()).collect();
    if chain_der.is_empty() {
        return Err("The .pfx has no certificate".to_string());
    }
    sign_pdf_with(pdf, &signing_key, &chain_der, params)
}

/// Sign `pdf` with a certificate from the Windows store (CNG). The private
/// key never leaves Windows — TPM/smart-card keys never leave their hardware.
pub fn sign_pdf_windows_store(
    pdf: Vec<u8>,
    thumbprint: &str,
    params: &SignParams,
) -> Result<Vec<u8>, String> {
    let signer = crate::winsign::CngSigner::acquire(thumbprint)?;
    let chain = signer.chain_der.clone();
    sign_pdf_with(pdf, &signer, &chain, params)
}

/// Shared signing pipeline, generic over the signer. `chain_der` is the
/// embedded certificate chain, leaf first.
fn sign_pdf_with<S>(
    pdf: Vec<u8>,
    signer: &S,
    chain_der: &[Vec<u8>],
    params: &SignParams,
) -> Result<Vec<u8>, String>
where
    S: signature::Signer<rsa::pkcs1v15::Signature>
        + signature::Keypair
        + spki::DynSignatureAlgorithmIdentifier,
{
    let leaf_der = chain_der.first().ok_or("No signing certificate")?;
    let leaf = Certificate::from_der(leaf_der).map_err(|e| format!("Certificate parse failed: {e}"))?;

    // ---- add the signature field, then serialize with placeholders ----
    let mut doc = Document::load_mem(&pdf).map_err(|e| format!("Could not read the PDF: {e}"))?;
    if has_signature(&doc) {
        return Err("This document already has a signature. Adding another one here would \
            break it, so nothing was signed. To sign, start from an unsigned copy."
            .to_string());
    }
    // Recognises our own placeholder: nothing already in the file holds its hash.
    let marker = Sha256::digest(&pdf);
    add_signature_field(&mut doc, params, &marker)?;
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).map_err(|e| format!("Could not write the PDF: {e}"))?;

    // ---- byte range = whole file minus the /Contents value ----
    let (lt, gt) = find_contents_gap(&bytes, &marker)?; // positions of '<' and '>'
    let file_len = bytes.len();
    let range = [0i64, lt as i64, (gt + 1) as i64, (file_len - gt - 1) as i64];
    patch_byte_range(&mut bytes[gt..], range)?; // written right after /Contents

    // ---- hash both signed regions (everything but the gap) ----
    let mut hasher = Sha256::new();
    hasher.update(&bytes[0..lt]);
    hasher.update(&bytes[gt + 1..file_len]);
    let digest = hasher.finalize();

    // ---- CMS detached signature over that digest ----
    let cms_der = build_cms(signer, &leaf, chain_der, &digest)?;
    let hex = hex_lower(&cms_der);
    let gap = gt - lt - 1; // hex characters available between the brackets
    if hex.len() > gap {
        return Err("Signature is larger than the reserved space".to_string());
    }
    // Overwrite the placeholder in place, zeros as padding.
    bytes[lt + 1..gt].fill(b'0');
    bytes[lt + 1..lt + 1 + hex.len()].copy_from_slice(hex.as_bytes());
    Ok(bytes)
}

fn load_rsa_key(der: &[u8]) -> Result<SigningKey<Sha256>, String> {
    let key = RsaPrivateKey::from_pkcs8_der(der)
        .or_else(|_| {
            use rsa::pkcs1::DecodeRsaPrivateKey;
            RsaPrivateKey::from_pkcs1_der(der)
        })
        .map_err(|_| "Unsupported key — this version signs with RSA .pfx files only".to_string())?;
    Ok(SigningKey::<Sha256>::new(key))
}

fn build_cms<S>(
    signing_key: &S,
    leaf: &Certificate,
    chain: &[Vec<u8>],
    digest: &[u8],
) -> Result<Vec<u8>, String>
where
    S: signature::Signer<rsa::pkcs1v15::Signature>
        + signature::Keypair
        + spki::DynSignatureAlgorithmIdentifier,
{
    let sha256 = AlgorithmIdentifierOwned {
        oid: OID_SHA256.parse().map_err(|_| "bad sha256 oid")?,
        parameters: None,
    };
    let eci = EncapsulatedContentInfo {
        econtent_type: OID_ID_DATA.parse().map_err(|_| "bad data oid")?,
        econtent: None, // detached
    };
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: leaf.tbs_certificate.issuer.clone(),
        serial_number: leaf.tbs_certificate.serial_number.clone(),
    });
    let signer_info = SignerInfoBuilder::new(signing_key, sid, sha256.clone(), &eci, Some(digest))
        .map_err(|_| "Could not prepare the signer".to_string())?;

    let mut builder = SignedDataBuilder::new(&eci);
    builder
        .add_digest_algorithm(sha256)
        .map_err(|_| "Could not add digest algorithm".to_string())?;
    // Embed the full chain so a validator can build the path offline.
    for c in chain {
        let cert = Certificate::from_der(c).map_err(|e| format!("Certificate parse: {e}"))?;
        builder
            .add_certificate(CertificateChoices::Certificate(cert))
            .map_err(|_| "Could not embed a certificate".to_string())?;
    }
    builder
        .add_signer_info::<_, rsa::pkcs1v15::Signature>(signer_info)
        .map_err(|_| "Signing failed".to_string())?;
    let ci = builder.build().map_err(|_| "Could not assemble the signature".to_string())?;
    ci.to_der().map_err(|_| "Could not encode the signature".to_string())
}

/// Does this file carry a digital signature that still fits it? A signature
/// notes which bytes it covers: all but the gap holding the signature itself.
/// Once a file is rebuilt, that note no longer points at a gap.
pub fn is_signed(bytes: &[u8]) -> bool {
    let key = b"/ByteRange";
    let mut at = 0;
    while let Some(found) = find(&bytes[at..], key) {
        at += found + key.len();
        let list: Vec<usize> = bytes[at..]
            .split(|b| b.is_ascii_whitespace() || b"[]".contains(b))
            .filter(|part| !part.is_empty())
            .map_while(|part| std::str::from_utf8(part).ok()?.parse().ok())
            .take(4)
            .collect();
        // Not a plain list of four: can't tell, so treat it as a signature.
        let [_, before, after, _] = list[..] else { return true };
        let gap = bytes.get(before..after).unwrap_or_default();
        let hex = |b: &u8| b.is_ascii_hexdigit() || b.is_ascii_whitespace() || b"<>".contains(b);
        if !gap.is_empty() && gap.iter().all(hex) {
            return true;
        }
    }
    false
}

/// Any filled-in signature, whether or not it still fits the file.
fn has_signature(doc: &Document) -> bool {
    doc.objects.values().filter_map(|o| o.as_dict().ok()).any(|d| {
        let value = d.get(b"V").ok().and_then(|o| o.as_dict().ok());
        d.has(b"ByteRange") || value.is_some_and(|v| v.has(b"ByteRange"))
    })
}

/// A name for the signature field that no field in the document has yet.
fn free_field_name(doc: &Document) -> String {
    let taken = |name: &str| {
        doc.objects.values().filter_map(|o| o.as_dict().ok()).any(|d| {
            d.get(b"T").and_then(|o| o.as_str()).is_ok_and(|t| t == name.as_bytes())
        })
    };
    (1..).map(|n| format!("ZugaSignature{n}")).find(|name| !taken(name)).unwrap_or_default()
}

/// Build the signature dictionary + an invisible widget field and register it
/// in the AcroForm.
fn add_signature_field(
    doc: &mut Document,
    params: &SignParams,
    marker: &[u8],
) -> Result<(), String> {
    // Signature dictionary. In-place patching keeps the lengths of /Contents
    // and /ByteRange fixed; /ByteRange must come after /Contents.
    let field_name = free_field_name(doc);
    let mut contents = marker.to_vec();
    contents.resize(CONTENTS_RESERVE, 0);
    let mut sig = Dictionary::new();
    sig.set("Type", Object::Name(b"Sig".to_vec()));
    sig.set("Filter", Object::Name(b"Adobe.PPKLite".to_vec()));
    sig.set("SubFilter", Object::Name(b"adbe.pkcs7.detached".to_vec()));
    sig.set("Contents", Object::String(contents, StringFormat::Hexadecimal));
    sig.set(
        "ByteRange",
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(9_999_999_999),
            Object::Integer(9_999_999_999),
            Object::Integer(9_999_999_999),
        ]),
    );
    if let Some(m) = pdf_date_now() {
        sig.set("M", Object::String(m.into_bytes(), StringFormat::Literal));
    }
    for (key, val) in [
        ("Reason", &params.reason),
        ("Name", &params.name),
        ("Location", &params.location),
    ] {
        if !val.is_empty() {
            sig.set(key, Object::String(val.clone().into_bytes(), StringFormat::Literal));
        }
    }
    let sig_id = doc.add_object(Object::Dictionary(sig));

    // Invisible signature widget (zero rect) on the first page.
    let first_page = doc
        .get_pages()
        .into_values()
        .next()
        .ok_or("The PDF has no pages")?;
    let mut field = Dictionary::new();
    field.set("Type", Object::Name(b"Annot".to_vec()));
    field.set("Subtype", Object::Name(b"Widget".to_vec()));
    field.set("FT", Object::Name(b"Sig".to_vec()));
    field.set("T", Object::String(field_name.into_bytes(), StringFormat::Literal));
    field.set("V", Object::Reference(sig_id));
    field.set("F", Object::Integer(132)); // Print (4) | Locked (128)
    field.set("Rect", Object::Array(vec![Object::Real(0.0); 4]));
    field.set("P", Object::Reference(first_page));
    let field_id = doc.add_object(Object::Dictionary(field));

    // Attach the widget to the page's /Annots.
    append_to_list(doc, first_page, b"Annots", field_id)?;

    // Register the field in the AcroForm and enable SigFlags.
    let root_id = match doc.trailer.get(b"Root") {
        Ok(Object::Reference(id)) => *id,
        _ => return Err("The PDF has no document catalog".to_string()),
    };
    let existing_af = doc
        .get_object(root_id)
        .ok()
        .and_then(|o| o.as_dict().ok())
        .and_then(|c| c.get(b"AcroForm").ok().cloned());
    let mut af = match &existing_af {
        Some(Object::Reference(id)) => {
            doc.get_object(*id).ok().and_then(|o| o.as_dict().ok()).cloned().unwrap_or_default()
        }
        Some(Object::Dictionary(d)) => d.clone(),
        _ => Dictionary::new(),
    };
    af.set("SigFlags", Object::Integer(3)); // SignaturesExist | AppendOnly
    let af_id = match existing_af {
        Some(Object::Reference(id)) => {
            doc.objects.insert(id, Object::Dictionary(af));
            id
        }
        _ => doc.add_object(Object::Dictionary(af)),
    };
    let catalog = doc
        .get_object_mut(root_id)
        .and_then(|o| o.as_dict_mut())
        .map_err(|e| format!("Document catalog: {e}"))?;
    catalog.set("AcroForm", Object::Reference(af_id));
    append_to_list(doc, af_id, b"Fields", field_id)
}

/// Add `item` to the array under `key` of dictionary `owner`, whether the array
/// sits right there or is an object of its own. A list that is there but can't
/// be read is an error: replacing it would drop what it holds.
fn append_to_list(
    doc: &mut Document,
    owner: ObjectId,
    key: &[u8],
    item: ObjectId,
) -> Result<(), String> {
    let label = String::from_utf8_lossy(key).into_owned();
    let dict = doc.get_dictionary(owner).map_err(|e| format!("Could not read /{label}: {e}"))?;
    let shared = match dict.get(key) {
        Ok(list) => match doc.dereference(list) {
            Ok((id, Object::Array(_))) => id,
            Ok((_, Object::Null)) => None,
            _ => return Err(format!("This PDF's /{label} list is damaged, so it was not signed")),
        },
        Err(_) => None,
    };
    let item = Object::Reference(item);
    if let Some(id) = shared {
        let list = doc.get_object_mut(id).and_then(|o| o.as_array_mut());
        list.map_err(|e| format!("Could not read /{label}: {e}"))?.push(item);
        return Ok(());
    }
    let dict = doc.get_dictionary_mut(owner).map_err(|e| format!("Could not read /{label}: {e}"))?;
    match dict.get_mut(key) {
        Ok(Object::Array(list)) => list.push(item),
        _ => dict.set(key, vec![item]),
    }
    Ok(())
}

/// Positions of the `<` and `>` bounding the /Contents placeholder, which is the
/// one hex string starting with `marker`.
fn find_contents_gap(bytes: &[u8], marker: &[u8]) -> Result<(usize, usize), String> {
    let start = format!("<{}", hex_lower(marker).to_uppercase());
    let lt = find(bytes, start.as_bytes())
        .ok_or("No signature placeholder found in the serialized PDF")?;
    let gt = lt + bytes[lt..]
        .iter()
        .position(|&b| b == b'>')
        .ok_or("Signature placeholder is not closed")?;
    Ok((lt, gt))
}

/// Overwrite the fixed-width `/ByteRange [...]` placeholder with the real
/// values, right-padding with spaces so the span length is unchanged.
fn patch_byte_range(bytes: &mut [u8], range: [i64; 4]) -> Result<(), String> {
    let key = find(bytes, b"/ByteRange").ok_or("No /ByteRange in the signed PDF")?;
    let open = key + bytes[key..].iter().position(|&b| b == b'[').ok_or("Malformed /ByteRange")?;
    let close = open + bytes[open..].iter().position(|&b| b == b']').ok_or("Malformed /ByteRange")?;
    let span = close - open + 1; // inclusive of both brackets
    let text = format!("[0 {} {} {}]", range[1], range[2], range[3]);
    if text.len() > span {
        return Err("Byte range did not fit the placeholder".to_string());
    }
    let mut buf = text.into_bytes();
    buf.resize(span, b' '); // pad; the trailing ']' already sits inside buf
    // Ensure the region still ends with ']' so the array parses.
    let last = buf.len() - 1;
    if buf[last] == b' ' {
        // Move the closing bracket to the very end, blanks before it.
        let bracket = buf.iter().position(|&b| b == b']').unwrap();
        buf[bracket] = b' ';
        buf[last] = b']';
    }
    bytes[open..=close].copy_from_slice(&buf);
    Ok(())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

/// Self-asserted signing time as a PDF date string (`D:YYYYMMDDHHmmSSZ`, UTC).
fn pdf_date_now() -> Option<String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    Some(format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y,
        m,
        d,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60,
    ))
}

/// Days since 1970-01-01 → (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

/// Test-only fixtures shared across this crate's test modules (e.g.
/// `timestamp.rs`'s tests need a signed PDF to timestamp).
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;
    use std::str::FromStr;
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Validity;

    /// A throwaway self-signed RSA identity packaged as a PKCS#12.
    pub(crate) fn make_test_pfx(password: &str) -> Vec<u8> {
        let mut rng = rand_core::OsRng;
        let key = RsaPrivateKey::new(&mut rng, 1024).unwrap(); // small = fast test
        let signer = SigningKey::<Sha256>::new(key.clone());
        let spki = SubjectPublicKeyInfoOwned::from_key(key.to_public_key()).unwrap();
        let subject = Name::from_str("CN=PD-EZ Test Root").unwrap();
        let validity = Validity::from_now(std::time::Duration::from_secs(3650 * 86_400)).unwrap();
        let builder = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            validity,
            subject,
            spki,
            &signer,
        )
        .unwrap();
        let cert = builder.build::<rsa::pkcs1v15::Signature>().unwrap();
        let cert_der = cert.to_der().unwrap();
        let key_der = key.to_pkcs8_der().unwrap().as_bytes().to_vec();

        let mut store = KeyStore::new();
        let chain = p12_keystore::PrivateKeyChain::new(
            key_der,
            b"zuga-test-kid",
            vec![p12_keystore::Certificate::from_der(&cert_der).unwrap()],
        );
        store.add_entry("test", p12_keystore::KeyStoreEntry::PrivateKeyChain(chain));
        store.writer(password).write().unwrap()
    }

    /// Full cryptographic verification of a signed PDF, self-contained: the
    /// byte range must tile the file, the CMS must parse, messageDigest must
    /// commit to the signed bytes, and the RSA signature over the signed
    /// attributes must verify against the certificate EMBEDDED in the CMS.
    /// Works for any signer (pfx or Windows store).
    pub(crate) fn verify_signed_pdf(signed: &[u8]) {
        use der::asn1::OctetString;
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use signature::Verifier;

        fn hex_decode(hex: &[u8]) -> Vec<u8> {
            hex.chunks(2)
                .map(|c| {
                    let hi = (c[0] as char).to_digit(16).unwrap();
                    let lo = (c[1] as char).to_digit(16).unwrap();
                    (hi * 16 + lo) as u8
                })
                .collect()
        }
        fn der_total_len(b: &[u8]) -> usize {
            let first = b[1];
            if first < 0x80 {
                2 + first as usize
            } else {
                let n = (first & 0x7f) as usize;
                let mut len = 0usize;
                for i in 0..n {
                    len = (len << 8) | b[2 + i] as usize;
                }
                2 + n + len
            }
        }

        let key = find(signed, b"/ByteRange").unwrap();
        let open = key + signed[key..].iter().position(|&b| b == b'[').unwrap();
        let close = open + signed[open..].iter().position(|&b| b == b']').unwrap();
        let text = std::str::from_utf8(&signed[open + 1..close]).unwrap();
        let nums: Vec<usize> = text.split_whitespace().map(|n| n.parse().unwrap()).collect();
        let (lt, gt) = (nums[1], nums[2] - 1);
        assert_eq!(nums[0], 0);
        assert_eq!(signed[lt], b'<');
        assert_eq!(signed[gt], b'>');
        assert_eq!(nums[2] + nums[3], signed.len(), "ranges must tile the file");

        let der = hex_decode(&signed[lt + 1..gt]);
        let ci = cms::content_info::ContentInfo::from_der(&der[..der_total_len(&der)]).unwrap();
        let sd = ci.content.decode_as::<cms::signed_data::SignedData>().unwrap();
        let si = sd.signer_infos.0.as_ref().iter().next().unwrap();

        let mut hasher = Sha256::new();
        hasher.update(&signed[0..lt]);
        hasher.update(&signed[gt + 1..signed.len()]);
        let expected = hasher.finalize();
        let md_oid: der::asn1::ObjectIdentifier = "1.2.840.113549.1.9.4".parse().unwrap();
        let attrs = si.signed_attrs.as_ref().expect("signed attrs present");
        let md_attr = attrs.iter().find(|a| a.oid == md_oid).expect("messageDigest attr");
        let md = md_attr.values.get(0).unwrap().decode_as::<OctetString>().unwrap();
        assert_eq!(md.as_bytes(), &expected[..], "messageDigest must cover the signed bytes");

        // Verify with the public key of the embedded signer certificate.
        let certs = sd.certificates.as_ref().expect("certificates embedded");
        let leaf = certs
            .0
            .iter()
            .find_map(|c| match c {
                cms::cert::CertificateChoices::Certificate(cert) => {
                    let matches = match &si.sid {
                        cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(isn) => {
                            isn.serial_number == cert.tbs_certificate.serial_number
                        }
                        _ => false,
                    };
                    matches.then_some(cert)
                }
                _ => None,
            })
            .expect("signer cert embedded in CMS");
        use rsa::pkcs1::DecodeRsaPublicKey;
        let spki_bytes =
            leaf.tbs_certificate.subject_public_key_info.subject_public_key.as_bytes().unwrap();
        let pubkey = rsa::RsaPublicKey::from_pkcs1_der(spki_bytes).unwrap();
        let vk = VerifyingKey::<Sha256>::new(pubkey);
        let sig = Signature::try_from(si.signature.as_bytes()).unwrap();
        vk.verify(&attrs.to_der().unwrap(), &sig).expect("PKCS#7 signature must verify");
    }

    /// A minimal one-page PDF that lopdf can round-trip.
    pub(crate) fn minimal_pdf() -> Vec<u8> {
        use lopdf::dictionary;
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::test_support::{make_test_pfx, minimal_pdf};
    use der::asn1::OctetString;
    use rsa::traits::PublicKeyParts as _;

    fn hex_decode(hex: &[u8]) -> Vec<u8> {
        hex.chunks(2)
            .map(|c| {
                let hi = (c[0] as char).to_digit(16).unwrap();
                let lo = (c[1] as char).to_digit(16).unwrap();
                (hi * 16 + lo) as u8
            })
            .collect()
    }

    /// Length of the leading DER TLV, so we can ignore the zero padding after it.
    fn der_total_len(b: &[u8]) -> usize {
        let first = b[1];
        if first < 0x80 {
            2 + first as usize
        } else {
            let n = (first & 0x7f) as usize;
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | b[2 + i] as usize;
            }
            2 + n + len
        }
    }

    fn parse_byte_range(bytes: &[u8]) -> [usize; 4] {
        let key = find(bytes, b"/ByteRange").unwrap();
        let open = key + bytes[key..].iter().position(|&b| b == b'[').unwrap();
        let close = open + bytes[open..].iter().position(|&b| b == b']').unwrap();
        let text = std::str::from_utf8(&bytes[open + 1..close]).unwrap();
        let nums: Vec<usize> = text.split_whitespace().map(|n| n.parse().unwrap()).collect();
        [nums[0], nums[1], nums[2], nums[3]]
    }

    /// End-to-end: sign a PDF, then cryptographically verify the result — the
    /// byte range tiles the file, the CMS parses, its messageDigest commits to
    /// the exact signed bytes, and the RSA signature over the signed attributes
    /// verifies. A signature that fails any of these is worse than none.
    #[test]
    fn sign_produces_verifiable_pkcs7() {
        let pfx = make_test_pfx("zuga");
        let params = SignParams {
            reason: "Approved".to_string(),
            name: "PD-EZ".to_string(),
            location: "".to_string(),
        };
        let signed = sign_pdf(minimal_pdf(), &pfx, "zuga", &params).unwrap();

        // 1. Byte range exactly tiles the file around the /Contents gap.
        // (find_contents_gap only works on the pre-sign placeholder; on signed
        // output the gap is derived from the byte range itself.)
        let br = parse_byte_range(&signed);
        let (lt, gt) = (br[1], br[2] - 1);
        assert_eq!(br[0], 0);
        assert_eq!(signed[lt], b'<', "range1 must end at the '<'");
        assert_eq!(signed[gt], b'>', "range2 must start after the '>'");
        assert_eq!(br[2] + br[3], signed.len(), "ranges must tile the file");

        // 2. /Contents decodes to a CMS SignedData.
        let der = hex_decode(&signed[lt + 1..gt]);
        let ci = cms::content_info::ContentInfo::from_der(&der[..der_total_len(&der)]).unwrap();
        let sd = ci.content.decode_as::<cms::signed_data::SignedData>().unwrap();
        let si = sd.signer_infos.0.as_ref().iter().next().unwrap();

        // 3. The signed messageDigest attribute equals SHA-256 of the two ranges.
        let mut hasher = Sha256::new();
        hasher.update(&signed[0..lt]);
        hasher.update(&signed[gt + 1..signed.len()]);
        let expected = hasher.finalize();
        let md_oid: der::asn1::ObjectIdentifier = "1.2.840.113549.1.9.4".parse().unwrap();
        let attrs = si.signed_attrs.as_ref().expect("signed attrs present");
        let md_attr = attrs.iter().find(|a| a.oid == md_oid).expect("messageDigest attr");
        let md_octets = md_attr.values.get(0).unwrap().decode_as::<OctetString>().unwrap();
        assert_eq!(md_octets.as_bytes(), &expected[..], "messageDigest must cover the signed bytes");

        // 4. The RSA signature over the DER-encoded signed attributes verifies.
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use signature::Verifier;
        let store = KeyStore::from_pkcs12(&pfx, "zuga").unwrap();
        let (_, chain) = store.private_key_chain().unwrap();
        let key = load_rsa_key(chain.key()).unwrap();
        let _ = key.as_ref().n(); // touch to ensure the key parsed
        let pubkey = rsa::RsaPublicKey::from(key.as_ref());
        let vk = VerifyingKey::<Sha256>::new(pubkey);
        let signed_attrs_der = attrs.to_der().unwrap();
        let sig = Signature::try_from(si.signature.as_bytes()).unwrap();
        vk.verify(&signed_attrs_der, &sig).expect("PKCS#7 signature must verify");
    }

    /// Signing adds its field to the form; it must never drop what is there,
    /// whether the lists sit inside their parent or are separate objects.
    #[test]
    fn signing_keeps_existing_annotations_and_fields() {
        use lopdf::dictionary;
        let pfx = make_test_pfx("zuga");
        for (annots_ref, fields_ref, form_ref) in
            [(false, false, false), (false, false, true), (true, true, false), (true, true, true)]
        {
            let label = format!("annots {annots_ref}, fields {fields_ref}, form {form_ref}");
            let mut doc = Document::load_mem(&minimal_pdf()).unwrap();
            let page_id = doc.get_pages()[&1];
            let widget = |n: &str| dictionary! {
                "Type" => "Annot", "Subtype" => "Widget", "FT" => "Tx",
                "T" => Object::string_literal(n), "V" => Object::string_literal("kept"),
                "Rect" => vec![10.into(), 10.into(), 90.into(), 30.into()],
            };
            let ids = [doc.add_object(widget("first")), doc.add_object(widget("second"))];
            let list = || Object::Array(ids.map(Object::Reference).to_vec());
            let annots = if annots_ref { doc.add_object(list()).into() } else { list() };
            doc.get_dictionary_mut(page_id).unwrap().set("Annots", annots);
            let fields = if fields_ref { doc.add_object(list()).into() } else { list() };
            let form = dictionary! { "Fields" => fields };
            let form = if form_ref { doc.add_object(form).into() } else { Object::Dictionary(form) };
            doc.catalog_mut().unwrap().set("AcroForm", form);
            let mut pdf = Vec::new();
            doc.save_to(&mut pdf).unwrap();

            let params =
                SignParams { reason: String::new(), name: String::new(), location: String::new() };
            let signed = sign_pdf(pdf, &pfx, "zuga", &params).unwrap();
            super::test_support::verify_signed_pdf(&signed);

            let out = Document::load_mem(&signed).unwrap();
            let names = |o: &Object| -> Vec<String> {
                let list = out.dereference(o).unwrap().1.as_array().unwrap();
                list.iter()
                    .map(|e| {
                        let d = out.dereference(e).unwrap().1.as_dict().unwrap();
                        String::from_utf8(d.get(b"T").unwrap().as_str().unwrap().to_vec()).unwrap()
                    })
                    .collect()
            };
            let want = ["first", "second", "ZugaSignature1"];
            let page = out.get_dictionary(out.get_pages()[&1]).unwrap();
            assert_eq!(names(page.get(b"Annots").unwrap()), want, "annotations: {label}");
            let form = out.dereference(out.catalog().unwrap().get(b"AcroForm").unwrap()).unwrap().1;
            assert_eq!(names(form.as_dict().unwrap().get(b"Fields").unwrap()), want, "fields: {label}");
        }
    }

    /// The placeholder for the new signature is found by what it is, not by
    /// being the first long run of zeros, and its field gets a free name.
    #[test]
    fn signing_is_not_misled_by_zeros_or_a_taken_name() {
        use lopdf::dictionary;
        let mut doc = Document::load_mem(&minimal_pdf()).unwrap();
        let taken = doc.add_object(dictionary! {
            "FT" => "Sig", "T" => Object::string_literal("ZugaSignature1"),
        });
        let form = doc.add_object(dictionary! { "Fields" => vec![taken.into()] });
        let catalog = doc.catalog_mut().unwrap();
        catalog.set("AcroForm", form);
        catalog.set("Zeros", Object::String(vec![0; 4096], StringFormat::Hexadecimal));
        let mut pdf = Vec::new();
        doc.save_to(&mut pdf).unwrap();

        let params =
            SignParams { reason: String::new(), name: String::new(), location: String::new() };
        let signed = sign_pdf(pdf, &make_test_pfx("zuga"), "zuga", &params).unwrap();
        let out = Document::load_mem(&signed).unwrap();
        let zeros = out.catalog().unwrap().get(b"Zeros").unwrap().as_str().unwrap();
        assert!(zeros == [0; 4096], "the signature was written over other data");
        super::test_support::verify_signed_pdf(&signed);
        let mut names: Vec<_> = out
            .objects
            .values()
            .filter_map(|o| o.as_dict().ok()?.get(b"T").ok()?.as_str().ok())
            .collect();
        names.sort();
        assert_eq!(names, [&b"ZugaSignature1"[..], &b"ZugaSignature2"[..]]);
    }

    /// Signing rebuilds the file, which ends any signature already in it.
    #[test]
    fn a_second_signature_is_refused() {
        let pfx = make_test_pfx("zuga");
        let params =
            SignParams { reason: String::new(), name: String::new(), location: String::new() };
        let once = sign_pdf(minimal_pdf(), &pfx, "zuga", &params).unwrap();
        assert!(is_signed(&once) && !is_signed(&minimal_pdf()));
        assert!(!is_signed(&[b"%moved ", &once[..]].concat()), "the signature no longer fits");
        let err = sign_pdf(once, &pfx, "zuga", &params).unwrap_err();
        assert!(err.contains("already has a signature"), "{err}");
    }

    #[test]
    fn byte_range_placeholder_is_patched_in_place() {
        let mut bytes = b"xx/ByteRange [0 9999999999 9999999999 9999999999] yy".to_vec();
        let before = bytes.len();
        patch_byte_range(&mut bytes, [0, 10, 5000, 42]).unwrap();
        assert_eq!(bytes.len(), before, "patch must not change length");
        let br = parse_byte_range(&bytes);
        assert_eq!(br, [0, 10, 5000, 42]);
        assert!(bytes.ends_with(b"]  yy") || bytes.windows(2).any(|w| w == b"] "));
    }
}

