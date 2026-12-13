use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default set of header field names to sign, in signing order.
///
/// `From` appears twice deliberately (RFC 6376 5.4 oversigning): the second
/// entry finds no further instance, so it contributes the null string but is
/// still listed in `h=`, which makes a relay that adds a second `From`
/// header break the signature instead of riding on it.
///
/// `To` is intentionally absent. It is rewritten by mailing lists and
/// forwarders, and signing it buys little: DMARC aligns on `From`, and the
/// SMTP envelope is not covered by DKIM at all.
const DEFAULT_SIGNED_HEADERS: &[&str] = &[
    "From",
    "From",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
];

/// Errors that can occur while configuring or using a [`DkimSigner`].
#[derive(Debug)]
pub enum DkimError {
    /// The supplied PEM data could not be parsed as a PKCS#8 RSA private key.
    InvalidKey(rsa::pkcs8::Error),
    /// RSA signing failed.
    Signing(rsa::Error),
}

impl fmt::Display for DkimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DkimError::InvalidKey(e) => write!(f, "invalid DKIM private key: {e}"),
            DkimError::Signing(e) => write!(f, "DKIM signing failed: {e}"),
        }
    }
}

impl std::error::Error for DkimError {}

/// Signs outgoing mail with a `DKIM-Signature` header (RFC 6376), using
/// RSA-SHA256 and relaxed/relaxed canonicalization against a single,
/// statically configured domain, selector, and private key.
pub struct DkimSigner {
    domain: String,
    selector: String,
    private_key: RsaPrivateKey,
    // Header field names to sign, in order, always stored lowercased:
    // DKIM matches names case-insensitively, so folding once here keeps
    // every later comparison a plain equality. Emitted verbatim as the
    // `h=` tag, which RFC 6376 lets us write in any case.
    headers: Vec<String>,
}

impl DkimSigner {
    /// Creates a signer from a PKCS#8 PEM-encoded RSA private key.
    ///
    /// The default signed-header list is `From, From, Subject, Date,
    /// Message-ID, MIME-Version, Content-Type, Content-Transfer-Encoding`;
    /// override it with [`headers`](Self::headers). `From` is listed twice
    /// on purpose, so that a relay adding a second `From` header breaks the
    /// signature (RFC 6376 5.4 oversigning). `To` is omitted because
    /// mailing lists and forwarders rewrite it.
    pub fn from_pkcs8_pem(
        pem: &str,
        domain: impl Into<String>,
        selector: impl Into<String>,
    ) -> Result<Self, DkimError> {
        let private_key = RsaPrivateKey::from_pkcs8_pem(pem).map_err(DkimError::InvalidKey)?;
        Ok(DkimSigner {
            domain: domain.into(),
            selector: selector.into(),
            private_key,
            headers: DEFAULT_SIGNED_HEADERS
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
        })
    }

    /// Overrides the default list of header field names to sign, in order.
    ///
    /// Per RFC 6376 §5.4, `From` should always be included. A name may be
    /// repeated to sign multiple instances of a repeated header field
    /// (§5.4.2), or to claim more instances than currently exist so the
    /// signature breaks if more are added later (§5.4).
    pub fn headers(mut self, names: &[&str]) -> Self {
        self.headers = names.iter().map(|s| s.to_ascii_lowercase()).collect();
        self
    }

    /// Whether `name` is one of the configured header field names to sign
    /// (case-insensitive). Used by the daemon to avoid capturing header
    /// data that DKIM signing will never look at.
    pub(crate) fn wants_header(&self, name: &str) -> bool {
        self.headers.iter().any(|h| h.eq_ignore_ascii_case(name))
    }

    /// Computes the `DKIM-Signature` header value (everything after
    /// `DKIM-Signature:`) for a message.
    ///
    /// `headers` is the ordered list of raw `(name, value)` pairs as
    /// delivered by the milter `'L'` command, verbatim. `truncated` must
    /// be set when `body` is known to be incomplete. In that case the
    /// signature gets a `l=NNN` tag with the size of the signed (canonicalized) body.
    pub(crate) fn sign(
        &self,
        headers: &[(String, Vec<u8>)],
        body: &[u8],
        truncated: bool,
    ) -> Result<String, DkimError> {
        let mut hasher = Sha256::new();
        let mut bc = BodyCanonicalizer::new(&mut hasher, truncated);
        bc.write(body);
        bc.done();
        let signed_body_len = bc.octets_written;
        let body_hash = hasher.finalize();
        let bh = BASE64.encode(body_hash);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut value = String::with_capacity(600);
        value.push_str("v=1; a=rsa-sha256; c=relaxed/relaxed; ");
        if truncated {
            write!(value, "l={signed_body_len}; ").unwrap();
        }
        write!(
            value,
            "d={}; s={}; t={}; h={}; bh={}; ",
            self.domain,
            self.selector,
            timestamp,
            self.headers.join(":"),
            bh,
        )
        .unwrap();
        value.push_str("b=");

        // Group actual header occurrences by lowercased name, preserving
        // their original top-to-bottom order so RFC 6376 5.4.2's
        // bottom-first duplicate handling can pop from the end.
        let mut remaining: HashMap<String, Vec<&(String, Vec<u8>)>> = HashMap::new();
        for pair in headers {
            remaining
                .entry(pair.0.to_ascii_lowercase())
                .or_default()
                .push(pair);
        }

        let mut signed_data = Vec::new();
        for name in &self.headers {
            if let Some(list) = remaining.get_mut(name)
                && let Some((actual_name, actual_value)) = list.pop()
            {
                signed_data
                    .extend_from_slice(&canonicalize_header_bytes(actual_name, actual_value));
                signed_data.extend_from_slice(b"\r\n");
            }
            // Absent header: per RFC 6376 5.4, contributes the null string
            // (nothing at all) but is still listed in h= above.
        }
        signed_data
            .extend_from_slice(canonicalize_header_relaxed("DKIM-Signature", &value).as_bytes());

        let digest = Sha256::digest(&signed_data);
        let signature = self
            .private_key
            .sign_with_rng(
                &mut rand::thread_rng(),
                Pkcs1v15Sign::new::<Sha256>(),
                &digest,
            )
            .map_err(DkimError::Signing)?;

        // Fold a long "b=" signature. Safe here since RFC 6376 3.7 treats
        // "b=" as empty for the hash just computed, and 3.2 has verifiers
        // strip FWS from tag values. The first line already has "b=" on it.
        let signature_b64 = BASE64.encode(signature);
        let first_len = signature_b64.len().min(FOLD_WIDTH - "b=".len());
        let (first, rest) = signature_b64.as_bytes().split_at(first_len);
        value.push_str(std::str::from_utf8(first).expect("base64 output is ASCII"));
        for chunk in rest.chunks(FOLD_WIDTH) {
            value.push_str("\n\t");
            value.push_str(std::str::from_utf8(chunk).expect("base64 output is ASCII"));
        }

        Ok(fold_tag_list(&value))
    }
}

/// Target column width used to fold the signature value into RFC 5322
/// continuation lines. This is the conventional "SHOULD" soft limit
/// (RFC 5322 §2.1.1), not the 998-octet hard limit.
const FOLD_WIDTH: usize = 78;

/// Folds a completed `DKIM-Signature` tag list into continuation lines
/// (bare LF followed by a TAB), packing whole tags onto each line up to
/// [`FOLD_WIDTH`] columns.
///
/// This value is handed to Postfix via the milter `SMFIR_ADDHEADER`
/// command, not written to the wire directly. Postfix's `cleanup_out_header()`
/// splits milter-supplied header values on a bare `'\n'` and writes each
/// piece as its own queue-file record, adding a leading TAB itself if a
/// continuation line doesn't already start with whitespace; it supplies the
/// CR of the eventual CRLF when the message is later transmitted. A literal
/// `\r` embedded here would therefore survive as stray data ahead of
/// Postfix's own line break, producing a spurious blank line -- so the fold
/// marker must be plain `"\n\t"`, never `"\r\n\t"`.
///
/// Folding is only ever inserted right after a `"; "` tag separator. RFC
/// 6376 §3.2's `tag-spec` grammar allows FWS both before the following
/// `tag-name` and after the previous `tag-value`, so a fold there is
/// exactly the whitespace the value already permits, and relaxed header
/// canonicalization (which every verifier applies, against the CRLF-folded
/// header Postfix actually puts on the wire) unfolds and collapses it
/// straight back to the original text, leaving the signature valid. No
/// tag value is ever split here, since that would corrupt the header hash
/// for anything but `b=` -- which arrives already folded, from
/// [`DkimSigner::sign`], so this function just treats it as one chunk.
fn fold_tag_list(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + value.len() / 8);
    let mut line_len = 0;
    let mut rest = value;
    loop {
        let (chunk, remainder) = match rest.find("; ") {
            Some(pos) => rest.split_at(pos + 2),
            None => (rest, ""),
        };
        if line_len > 0 && line_len + chunk.len() > FOLD_WIDTH {
            out.push_str("\n\t");
            line_len = 0;
        }
        out.push_str(chunk);
        line_len += chunk.len();
        if remainder.is_empty() {
            break;
        }
        rest = remainder;
    }
    out
}

/// RFC 6376 §3.4.2 relaxed header canonicalization of one header field.
/// Returns `"name:value"` (no trailing CRLF, no space after the colon).
///
/// For a header field taken from the message itself use
/// [`canonicalize_header_bytes`]; this wrapper is for values we generate
/// ourselves and therefore know to be valid UTF-8.
fn canonicalize_header_relaxed(name: &str, value: &str) -> String {
    String::from_utf8_lossy(&canonicalize_header_bytes(name, value.as_bytes())).into_owned()
}

/// As [`canonicalize_header_relaxed`], but byte-exact.
///
/// A message's header values are arbitrary octets. MUAs still emit raw
/// Latin-1 (and other 8-bit) bytes in `Subject:` and in display names rather
/// than RFC 2047 encoded words
fn canonicalize_header_bytes(name: &str, value: &[u8]) -> Vec<u8> {
    let name = trim_wsp_str(name).to_ascii_lowercase();
    let unfolded = unfold_bytes(value);
    let collapsed = collapse_wsp(&unfolded);
    let trimmed = trim_wsp(&collapsed);
    let mut out = Vec::with_capacity(name.len() + 1 + trimmed.len());
    out.extend_from_slice(name.as_bytes());
    out.push(b':');
    out.extend_from_slice(trimmed);
    out
}

/// RFC 5322 unfolding: a line terminator immediately followed by WSP is
/// removed, keeping the WSP itself (later collapsed by [`collapse_wsp`]).
///
/// Accept "\r\n", "\r" or "\n" as line terminator. Postfix milter protocol uses "\n".
fn unfold_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let terminator = match bytes[i] {
            b'\r' if bytes.get(i + 1) == Some(&b'\n') => 2,
            b'\r' | b'\n' => 1,
            _ => 0,
        };
        if terminator > 0 && matches!(bytes.get(i + terminator), Some(b' ' | b'\t')) {
            i += terminator;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Converts every run of one or more WSP (space/tab) bytes to a single SP.
fn collapse_wsp(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_wsp = false;
    for &b in bytes {
        if b == b' ' || b == b'\t' {
            in_wsp = true;
        } else {
            if in_wsp {
                out.push(b' ');
                in_wsp = false;
            }
            out.push(b);
        }
    }
    out
}

fn is_wsp(b: &u8) -> bool {
    *b == b' ' || *b == b'\t'
}

fn trim_wsp(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| !is_wsp(b)).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|b| !is_wsp(b)).map_or(0, |i| i + 1);
    if start >= end {
        &[]
    } else {
        &bytes[start..end]
    }
}

fn trim_wsp_str(s: &str) -> &str {
    // Header names and values are always ASCII, so byte and char
    // boundaries coincide; safe to reuse the byte-oriented trimmer.
    std::str::from_utf8(trim_wsp(s.as_bytes())).unwrap_or(s)
}

// Something we can just dump &[u8] data into that never fails
trait Pipe {
    fn write(&mut self, data: &[u8]);
    fn done(&mut self);
}

impl Pipe for Sha256 {
    fn write(&mut self, data: &[u8]) {
        self.update(data);
    }
    fn done(&mut self) {}
}

/// RFC 6376 §3.4.4 relaxed body canonicalization.
struct BodyCanonicalizer<'a, P: Pipe> {
    out: &'a mut P,
    buf: Vec<u8>,            // holds an incomplete trailing line across write() calls
    pending_blanks: usize,   // count of blank CRLF lines not yet emitted
    octets_written: usize,   // number of octets written to out
    body_is_truncated: bool, // user said that the body has been truncated
}

impl<'a, P: Pipe> BodyCanonicalizer<'a, P> {
    fn new(out: &'a mut P, body_is_truncated: bool) -> Self {
        Self {
            out,
            buf: Vec::new(),
            pending_blanks: 0,
            octets_written: 0,
            body_is_truncated,
        }
    }
}

impl<'a, P: Pipe> Pipe for BodyCanonicalizer<'a, P> {
    fn write(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
        let mut start = 0;
        while let Some(pos) = self.buf[start..].windows(2).position(|w| w == b"\r\n") {
            let line_end = start + pos;
            self.emit_line(start..line_end);
            start = line_end + 2;
        }
        self.buf.drain(..start); // keep only the unterminated remainder
    }

    fn done(&mut self) {
        if !self.buf.is_empty() && !self.body_is_truncated {
            // last line has no trailing CRLF in input; still gets one in output
            self.emit_line(0..self.buf.len());
        }
        // pending_blanks simply never flushed => correctly dropped
        self.out.done();
    }
}

impl<'a, P: Pipe> BodyCanonicalizer<'a, P> {
    fn emit_line(&mut self, range: std::ops::Range<usize>) {
        let mut canon = Vec::with_capacity(range.len());
        append_canonical_line(&mut canon, &self.buf[range]);
        self.emit_canon(canon);
    }

    fn emit_canon(&mut self, canon: Vec<u8>) {
        if canon.is_empty() {
            self.pending_blanks += 1;
        } else {
            // Any blanks buffered so far precede real content, so they are
            // not trailing after all: flush them now. A run of blanks is
            // only ever dropped when done() is reached with none flushed.
            for _ in 0..self.pending_blanks {
                self.out.write(b"\r\n");
                self.octets_written += 2;
            }
            self.pending_blanks = 0;
            self.out.write(&canon);
            self.out.write(b"\r\n");
            self.octets_written += canon.len() + 2;
        }
    }
}

/// Collapses intra-line WSP runs to a single SP and drops trailing WSP,
/// appending the result (without a line terminator) to `out`.
fn append_canonical_line(out: &mut Vec<u8>, line: &[u8]) {
    let mut in_wsp = false;
    for &b in line {
        if b == b' ' || b == b'\t' {
            in_wsp = true;
        } else {
            if in_wsp {
                out.push(b' ');
                in_wsp = false;
            }
            out.push(b);
        }
    }
    // A trailing WSP run is simply never flushed.
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rsa::RsaPublicKey;

    fn unfold(value: &str) -> String {
        String::from_utf8_lossy(&unfold_bytes(value.as_bytes())).into_owned()
    }

    // RFC 6376 3.4.4: SHA-256 of the empty string, published directly in
    // the RFC text as the hash of a relaxed-canonicalized empty body.
    const EMPTY_BODY_SHA256_B64: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    #[test]
    fn wants_header_matches_configured_names_case_insensitively() {
        let signer = DkimSigner {
            domain: "example.com".to_string(),
            selector: "sel1".to_string(),
            private_key: get_test_private_key(),
            headers: vec!["from".to_string(), "subject".to_string()],
        };
        assert!(signer.wants_header("From"));
        assert!(signer.wants_header("subject"));
        assert!(signer.wants_header("SUBJECT"));
        assert!(!signer.wants_header("To"));
    }

    #[test]
    fn fold_tag_list_packs_tags_up_to_width_without_splitting_one() {
        let value = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; \
                      s=selector1; t=1234567890; h=from:subject:date; \
                      bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; \
                      cc=short";
        let folded = fold_tag_list(value);

        assert!(folded.contains("\n\t"), "long value was not folded at all");
        assert!(
            !folded.contains('\r'),
            "fold marker must be bare LF: Postfix supplies the CR itself \
             when it later re-emits the header, and a literal CR here \
             survives as stray data ahead of that, producing a blank line"
        );
        for line in folded.split("\n\t") {
            assert!(line.len() <= FOLD_WIDTH, "line exceeds width: {line:?}");
        }
        // Postfix re-emits each LF-separated piece with a real CRLF; relaxed
        // unfolding+collapsing of that wire form (what every verifier
        // applies) must reproduce the pre-fold canonical text, i.e. no fold
        // landed in the middle of a tag.
        let on_the_wire = folded.replace('\n', "\r\n");
        assert_eq!(
            collapse_wsp(unfold(&on_the_wire).as_bytes()),
            collapse_wsp(value.as_bytes())
        );
    }

    #[test]
    fn fold_tag_list_leaves_short_value_on_one_line() {
        let value = "v=1; a=rsa-sha256; d=x.com; b=AAAA";
        assert_eq!(fold_tag_list(value), value);
    }

    #[test]
    fn header_lowercases_name_and_removes_space_after_colon() {
        // RFC 6376 3.4.5 Example: "A: X" canonicalizes to "a:X".
        assert_eq!(canonicalize_header_relaxed("A", " X"), "a:X");
        assert_eq!(canonicalize_header_relaxed("SUBJect", "AbC"), "subject:AbC");
    }

    #[test]
    fn header_unfolds_and_collapses_and_trims() {
        // RFC 6376 3.4.5 Example: "B : Y<HTAB><CRLF><HTAB>Z<SP><SP>"
        // canonicalizes to "b:Y Z".
        assert_eq!(canonicalize_header_relaxed("B ", "Y\t\r\n\tZ  "), "b:Y Z");
    }

    #[test]
    fn header_with_no_embedded_fold_is_unaffected_by_unfold() {
        assert_eq!(
            canonicalize_header_relaxed("X", "plain value"),
            "x:plain value"
        );
    }

    #[test]
    fn unfold_removes_only_the_crlf_before_wsp() {
        assert_eq!(unfold("Y\t\r\n\tZ"), "Y\t\tZ");
        assert_eq!(unfold("no fold here"), "no fold here");
    }

    #[test]
    fn header_folded_with_bare_lf_canonicalizes_like_crlf() {
        // This is the form Postfix actually delivers: milter8_header() passes
        // the queue-file value through, whose continuation lines are separated
        // by a bare LF ("Sendmail 8 sends multi-line headers as text separated
        // by newline"). The verifier sees the CRLF-folded wire form, so both
        // must canonicalize to the same octets or the signature fails on every
        // message with a folded signed header.
        assert_eq!(
            canonicalize_header_bytes("Subject", b"Y\t\n\tZ  "),
            canonicalize_header_bytes("Subject", b"Y\t\r\n\tZ  ")
        );
        assert_eq!(canonicalize_header_bytes("B ", b"Y\t\n\tZ  "), b"b:Y Z");
    }

    #[test]
    fn header_value_octets_are_hashed_verbatim() {
        // Raw 8-bit bytes in a header value are not valid UTF-8 and must not
        // be replaced by U+FFFD: the verifier hashes what is on the wire.
        assert_eq!(
            canonicalize_header_bytes("Subject", b"Verl\xe4gerung"),
            b"subject:Verl\xe4gerung"
        );
    }

    #[test]
    fn body_collapses_and_trims_per_rfc_example() {
        // RFC 6376 3.4.5 Example 1/2: body " C \r\nD \t E\r\n\r\n\r\n"
        // canonicalizes (relaxed) to " C\r\nD E\r\n".
        let raw = b" C \r\nD \t E\r\n\r\n\r\n";
        assert_eq!(canonicalize_body(raw, false), b" C\r\nD E\r\n");
    }

    #[test]
    fn body_adds_missing_trailing_crlf() {
        assert_eq!(canonicalize_body(b"Hello", false), b"Hello\r\n");
    }

    #[test]
    fn body_of_only_blank_lines_canonicalizes_to_empty() {
        assert_eq!(canonicalize_body(b"\r\n", false), b"");
        assert_eq!(canonicalize_body(b"\r\n\r\n\r\n", false), b"");
    }

    #[test]
    fn body_keeps_leading_blank_lines() {
        // Only a trailing run of blank lines is stripped (RFC 6376 §3.4.4);
        // blank lines before the first non-blank line must survive.
        assert_eq!(
            canonicalize_body(b"\r\n\r\n    \t\t\t\r\nhello\r\n", false),
            b"\r\n\r\n\r\nhello\r\n"
        );
    }

    #[test]
    fn empty_body_canonicalizes_to_empty_string_not_crlf() {
        let canonical = canonicalize_body(b"", false);
        assert_eq!(canonical, b"");
        let hash = Sha256::digest(canonical);
        assert_eq!(BASE64.encode(hash), EMPTY_BODY_SHA256_B64);
    }

    #[test]
    fn empty_body_hash_is_correct() {
        let hash = Sha256::digest([]);
        assert_eq!(BASE64.encode(hash), EMPTY_BODY_SHA256_B64);
    }

    #[test]
    fn sign_produces_independently_verifiable_signature() {
        let (private_key, public_key) = get_test_keys();
        let signer = DkimSigner {
            domain: "example.com".to_string(),
            selector: "sel1".to_string(),
            private_key,
            headers: vec!["from".to_string(), "subject".to_string()],
        };
        let headers = vec![
            ("From".to_string(), b"alice@example.com".to_vec()),
            ("Subject".to_string(), b"Hello".to_vec()),
        ];
        let body: &[u8] = b"body text\r\n";
        let value = signer.sign(&headers, body, false).unwrap();

        assert!(value.starts_with("v=1; a=rsa-sha256; c=relaxed/relaxed;"));
        assert!(value.contains("h=from:subject;"));
        assert!(!value.contains("l=0"));
        // A real 2048-bit signature makes the value long enough to fold;
        // the signature must still verify against the folded text below.
        assert!(value.contains("\n\t"));
        assert!(!value.contains('\r'), "fold marker must be bare LF");
        for line in value.split("\n\t") {
            assert!(line.len() <= FOLD_WIDTH, "line exceeds width: {line:?}");
        }

        let b_pos = value.rfind("b=").unwrap();

        let bh_start = value.find("bh=").unwrap() + 3;
        let bh_end = value[bh_start..].find(';').unwrap() + bh_start;
        let expected_bh = BASE64.encode(Sha256::digest(canonicalize_body(body, false)));
        assert_eq!(&value[bh_start..bh_end], expected_bh);

        // Postfix re-emits each LF-separated piece of the header with a
        // real CRLF; verify against that wire form, the same way a real
        // downstream verifier would.
        let on_the_wire = value.replace('\n', "\r\n");
        let b_pos_wire = on_the_wire.rfind("b=").unwrap();

        // Rebuild the exact bytes sign() should have hashed and verify
        // the signature independently via the public key.
        let mut signed_data = Vec::new();
        signed_data
            .extend_from_slice(canonicalize_header_relaxed("From", "alice@example.com").as_bytes());
        signed_data.extend_from_slice(b"\r\n");
        signed_data.extend_from_slice(canonicalize_header_relaxed("Subject", "Hello").as_bytes());
        signed_data.extend_from_slice(b"\r\n");
        signed_data.extend_from_slice(
            canonicalize_header_relaxed("DKIM-Signature", &on_the_wire[..b_pos_wire + 2])
                .as_bytes(),
        );
        let digest = Sha256::digest(&signed_data);

        // Verifiers strip fold whitespace from a tag's value (RFC 6376 3.2).
        let b_value: String = value[b_pos + 2..]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let signature = BASE64.decode(&b_value).unwrap();
        public_key
            .verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &signature)
            .unwrap();
    }

    #[test]
    fn sign_with_truncate0_declares_l0_and_empty_body_hash() {
        let signer = DkimSigner {
            domain: "example.com".to_string(),
            selector: "sel1".to_string(),
            private_key: get_test_private_key(),
            headers: vec!["from".to_string()],
        };
        let headers = vec![("From".to_string(), b"alice@example.com".to_vec())];
        let value = signer.sign(&headers, b"", true).unwrap();

        assert!(value.contains("l=0;"));
        let bh_start = value.find("bh=").unwrap() + 3;
        let bh_end = value[bh_start..].find(';').unwrap() + bh_start;
        assert_eq!(&value[bh_start..bh_end], EMPTY_BODY_SHA256_B64);
    }

    #[test]
    fn sign_with_truncated_body_declares_length_of_complete_lines() {
        let signer = DkimSigner {
            domain: "example.com".to_string(),
            selector: "sel1".to_string(),
            private_key: get_test_private_key(),
            headers: vec!["from".to_string()],
        };
        let headers = vec![("From".to_string(), b"alice@example.com".to_vec())];
        // The cut falls inside the second line, which must not be hashed
        // or counted: a verifier hashes the first l= octets of the full
        // canonicalized body, and those are exactly "abc\r\n".
        let value = signer.sign(&headers, b"abc\r\ndef", true).unwrap();

        assert!(value.contains("l=5;"), "missing l=5 in {value}");
        let bh_start = value.find("bh=").unwrap() + 3;
        let bh_end = value[bh_start..].find(';').unwrap() + bh_start;
        assert_eq!(
            &value[bh_start..bh_end],
            BASE64.encode(Sha256::digest(b"abc\r\n"))
        );
    }

    #[test]
    fn sign_treats_absent_header_as_null_string_but_still_lists_it() {
        let signer = DkimSigner {
            domain: "example.com".to_string(),
            selector: "sel1".to_string(),
            private_key: get_test_private_key(),
            headers: vec!["from".to_string(), "comments".to_string()],
        };
        // No "Comments" header actually present.
        let headers = vec![("From".to_string(), b"alice@example.com".to_vec())];
        let value = signer.sign(&headers, b"", false).unwrap();
        assert!(value.contains("h=from:comments;"));
    }

    #[test]
    fn sign_uses_bottom_most_instance_first_for_duplicates() {
        let (private_key, public_key) = get_test_keys();
        let signer = DkimSigner {
            domain: "example.com".to_string(),
            selector: "sel1".to_string(),
            private_key,
            headers: vec!["received".to_string(), "received".to_string()],
        };
        // RFC 6376 5.4.2's own example: three Received headers, sign two,
        // bottom-to-top order means <C> then <B>.
        let headers = vec![
            ("Received".to_string(), b"<A>".to_vec()),
            ("Received".to_string(), b"<B>".to_vec()),
            ("Received".to_string(), b"<C>".to_vec()),
        ];
        let value = signer.sign(&headers, b"", false).unwrap();
        let b_pos = value.rfind("b=").unwrap();
        // Postfix re-emits each LF-separated piece of the header with a
        // real CRLF; verify against that wire form, as a real downstream
        // verifier would.
        let on_the_wire = value.replace('\n', "\r\n");
        let b_pos_wire = on_the_wire.rfind("b=").unwrap();

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(canonicalize_header_relaxed("Received", "<C>").as_bytes());
        signed_data.extend_from_slice(b"\r\n");
        signed_data.extend_from_slice(canonicalize_header_relaxed("Received", "<B>").as_bytes());
        signed_data.extend_from_slice(b"\r\n");
        signed_data.extend_from_slice(
            canonicalize_header_relaxed("DKIM-Signature", &on_the_wire[..b_pos_wire + 2])
                .as_bytes(),
        );
        let digest = Sha256::digest(&signed_data);
        let b_value: String = value[b_pos + 2..]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let signature = BASE64.decode(&b_value).unwrap();
        public_key
            .verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &signature)
            .unwrap();
    }

    impl Pipe for Vec<u8> {
        fn write(&mut self, data: &[u8]) {
            self.extend(data);
        }
        fn done(&mut self) {}
    }

    fn canonicalize_body(body: &[u8], truncated: bool) -> Vec<u8> {
        let mut v: Vec<u8> = Vec::new();
        let mut bc = BodyCanonicalizer::new(&mut v, truncated);
        bc.write(body);
        bc.done();
        let octets_written = bc.octets_written;
        assert_eq!(octets_written, v.len());
        v
    }

    #[test]
    fn truncated_canonicalization_is_prefix_of_full() {
        let bodies: &[&[u8]] = &[
            b"line one\r\nline  two  \r\n\r\n\r\nline three\r\n",
            b"a \t b\r\n\r\nx\r\n\r\n",
            b"no trailing crlf at all",
            b"ends with cr\r",
            b"tabs\t\tand   spaces \r\nmore body\r\n\r\ntail",
            b"\r\n\r\nleading blanks\r\n",
        ];
        for body in bodies {
            let mut full = Vec::new();
            let mut bc = BodyCanonicalizer::new(&mut full, false);
            bc.write(body);
            bc.done();
            for k in 0..=body.len() {
                let mut v = Vec::new();
                let mut bc = BodyCanonicalizer::new(&mut v, true);
                bc.write(&body[..k]);
                bc.done();
                assert_eq!(bc.octets_written, v.len());
                assert!(
                    full.starts_with(&v),
                    "cut at {k} of {body:?}: {v:?} not a prefix of {full:?}"
                );
            }
        }
    }

    #[test]
    fn truncated_body_canonicalization_stops_at_last_complete_line() {
        // Whatever follows the last CRLF of a truncated body is unknown;
        // the signed prefix must not depend on where the cut happened.
        let cases: &[(&[u8], &[u8])] = &[
            (b"abc\r\ndef", b"abc\r\n"),   // cut mid-line
            (b"abc\r\ndef\r", b"abc\r\n"), // cut between CR and LF
            (b"a  b\r\nc  ", b"a b\r\n"),  // cut inside trailing whitespace
            (b"abc\r\n\r\n", b"abc\r\n"),  // trailing blank line dropped
            (b"abc", b""),                 // nothing complete at all
            (b"", b""),
        ];
        for (input, expected) in cases {
            assert_eq!(canonicalize_body(input, true), *expected, "input {input:?}");
        }
        // Untruncated input still completes the last line.
        assert_eq!(canonicalize_body(b"abc\r\ndef", false), b"abc\r\ndef\r\n");
    }

    fn get_test_keys() -> (RsaPrivateKey, RsaPublicKey) {
        let private_key = get_test_private_key();
        let public_key = RsaPublicKey::from(&private_key);
        (private_key, public_key)
    }

    fn get_test_private_key() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_pem(get_test_private_key_pem()).unwrap()
    }

    pub(crate) fn get_test_private_key_pem() -> &'static str {
        concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCkvuBdTMNsByva\n",
            "UnBnO+h2l3/dCWCENSq7LRroK+r4biW0FarZZhNodH62RraRZfSPwKT5oogz3s5l\n",
            "rKgMITsjpAGXJ2LtwIqHgDSqUkSaFg3YKQrENhxLp1+W/LWeQBzoUYaRANn/JKJh\n",
            "obzNrBfP5RlYOaWVmXfNnAJ9nBuu5WI31U34L2p9yIdJLnwwubjZ1LqSJIfMm9C2\n",
            "+PFKkvhIDINhJrV9jHhqgvSmYe5/x5d9sMtiW7X34Qz2P1FWKjd4nJs51kAjln8b\n",
            "DGo4QGVM/3GHz5kDX4+ZkEnFl6gEvLvk/sKup4WCHpI1oCG6IdZud7XSScqOijNf\n",
            "jl/iBCNbAgMBAAECggEAOTcDQ9PbkMKC091KpUe0ia8+3Fyb1P6D+yKElDpgbewP\n",
            "ExZtUfg16FKBCTvQvvlaMKyWfw4X4G/SXZRTfnbyC4QzezPWEz0Jv1pir/5HTf43\n",
            "y6khUJh8Rjf4Jj9Ysf+RKovZwLU7gHVQIbkikYlhcbWekjnfDHASn+k9IjObl6cK\n",
            "T9uFRblYtcJuWPRIsoTBK41OYhnhlSXH56ZEd5qZODYu/2EPykfn/QZMKdXwmIfv\n",
            "JaHP6uhpQ100zPTruhLPROMus+lM0qsHDdsKGserWJbF2JxR+KjmrzEEgY/AssAL\n",
            "ceL2L1Hh3o0J/X9or/S+9I3dDcjeuItfpVqYiUQ0aQKBgQDe51uPa9gZV7oXFO+w\n",
            "g6wTVJqzMon/NYYc9D0vmmhOl3N82PHDbPWEist82oL1nckRQCaHovBPqpQW9hcQ\n",
            "x1GHpp+mHzHuL8BIpbun8W3exitisDg49F/btvIQbx2clrlZ8HRaN1ZFEL2s4kHy\n",
            "ib4sbCSYqqPGox3cMDbPJRQCIwKBgQC9NOjhRbSA9IglmyAN6NFXNiPGt8mBxKlR\n",
            "9VWQy+WSM5It1I9oYp8apR6LSADj1VRDMtaoULY199YffyPAR5kvU3KyIpO14brZ\n",
            "vYeDL33qEfzGXT0P4uBIzUSXCOB+5xoHA46kWEu+ccMO8mMRvpN3mvvxsVHG1FkI\n",
            "MNdECABhaQKBgAd3Mj7cetFmecoaHmkID/RZyhCkabDNhx9jIsV8Y2/2bJzK21YT\n",
            "SSnWSDh3TRmS3lAgmOnEEE5qxSj7twwN0PI9J22178MtgEAupNlcIbTraDqW8lsd\n",
            "/DPsrbDVN+WtuqmDfzIiVlZb2C55KYJJEMCGIremR3P4tKBSUROhB0mHAoGAA/py\n",
            "0xnGG9gIbNIAMIqurCjFQ85lfEcIUGLaM7s1zocrEa+gfE9mjQbfx4nyCthXdzpA\n",
            "bTWVPzlA1VS1Cbv3qpkUlk5H0NE4Po/Po6CCA0PxjrIzMHxSvvUh9hMHtWNilrcq\n",
            "bqY0oYJ+2XebQapCK4ekuIZD8+xPGu7798A7UdECgYEAmLwR2CX1hHo2ZEFpI2LZ\n",
            "iWMElRCHvBStT/4dTPSczxIxpmztQGG8eKc3RYIRPT1Qr8E/kf15Yx05mM8Lco+X\n",
            "6Ak5F2Alu66gsi2JjVqdCaswvB/wkMCaByFSOdC6hUisNwT3RXc9i+tQuJL3v1Om\n",
            "b2CcW8xCk6lZU515owH0bXM=\n",
            "-----END PRIVATE KEY-----\n",
        )
    }
}
