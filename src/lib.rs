#![doc = include_str!("../README.md")]

use mail_parser::{HeaderName, MessageParser, MessagePart};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub mod cli;
mod daemon;
mod dkim;
mod milter;
mod reader_extention;
pub mod spamhaus_zen;

pub use dkim::{DkimError, DkimSigner};

#[derive(Default)]
struct MailInfoStorage {
    sender: String,
    recipients: Vec<String>,
    macros: HashMap<String, String>,
    id: String, // postfix queue ident
    mail_buffer: Vec<u8>,
    // Raw (name, value) pairs for headers DKIM signing actually uses,
    // captured verbatim and in order from the milter 'L' command (never
    // re-derived by parsing `mail_buffer`, which avoids any ambiguity from
    // embedded header folding). Empty when no DkimSigner is configured.
    dkim_header_pairs: Vec<(String, Vec<u8>)>,
    // Byte offset into `mail_buffer` where the body starts, i.e. right
    // after the blank-line separator. Used only for DKIM signing.
    header_end: usize,
    // Has the body been truncated by the `--truncate` feature?
    // Used by the DKIM signer to declare the signed body length with an
    // `l=` tag. A partial body means everything after the signed prefix
    // is unauthenticated; see README_DKIM.md before combining DKIM
    // signing with --truncate.
    body_is_truncated: bool,
}

/// Provides read-only access to a parsed email message.
///
/// This is the main interface for classifier functions to query information about an email.
/// It provides convenient accessors for email headers, body content, envelope information,
/// and logging utilities.
///
/// # Default Values
///
/// Accessor methods return default values (empty string `""` for text fields, `0.0` for
/// numeric fields like spam score) when the requested information is missing or unavailable.
/// This design allows classifiers to use simple expressions (e.g., string comparisons,
/// pattern matching) without needing special-case code for missing fields.
///
/// # Decision Methods
///
/// When a classifier reaches a final decision, it should use one of the decision methods:
/// [`accept`](Self::accept), [`reject`](Self::reject), or [`quarantine`](Self::quarantine).
/// These methods log the decision with a reason and return the appropriate [`ClassifyResult`].
pub struct MailInfo<'a> {
    storage: &'a MailInfoStorage,
    msg: mail_parser::Message<'a>,
}

impl MailInfo<'_> {
    /// Returns the email address from the `From:` header.
    pub fn get_from_address(&self) -> &str {
        self.msg
            .header(HeaderName::From)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.address())
            .unwrap_or("")
    }
    /// Returns the display name from the `From:` header.
    pub fn get_from_name(&self) -> &str {
        self.msg
            .header(HeaderName::From)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.name())
            .unwrap_or("")
    }
    /// Returns the email address from the `To:` header.
    pub fn get_to_address(&self) -> &str {
        self.msg
            .header(HeaderName::To)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.address())
            .unwrap_or("")
    }
    /// Returns the display name from the `To:` header.
    pub fn get_to_name(&self) -> &str {
        self.msg
            .header(HeaderName::To)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.name())
            .unwrap_or("")
    }
    /// Returns the email address from the `Reply-To:` header.
    pub fn get_replyto_address(&self) -> &str {
        self.msg
            .header(HeaderName::ReplyTo)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.address())
            .unwrap_or("")
    }
    /// Returns the display name from the `Reply-To:` header.
    pub fn get_replyto_name(&self) -> &str {
        self.msg
            .header(HeaderName::ReplyTo)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.name())
            .unwrap_or("")
    }
    /// Returns the `Subject:` header value.
    pub fn get_subject(&self) -> &str {
        self.msg
            .header(HeaderName::Subject)
            .and_then(|v| v.as_text())
            .unwrap_or("")
    }
    /// Returns the list identifier from the `List-ID` header.
    ///
    /// This is the address part of the header, e.g. `list.example.org` for
    /// `List-Id: My List <list.example.org>`. Senders that omit the angle
    /// brackets are returned as-is, since the parser then puts the whole
    /// value into the name part.
    pub fn get_list_id(&self) -> &str {
        self.msg
            .header(HeaderName::ListId)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.address().or_else(|| v.name()))
            .unwrap_or("")
    }
    /// Returns the SMTP envelope sender (MAIL FROM address).
    pub fn get_sender(&self) -> &str {
        &self.storage.sender
    }
    /// Returns the first text/plain body part of the message.
    pub fn get_text(&self) -> std::borrow::Cow<'_, str> {
        self.msg.body_text(0).unwrap_or(Cow::Borrowed(""))
    }
    /// Returns all SMTP envelope recipients (RCPT TO addresses).
    pub fn get_recipients(&self) -> &[String] {
        &self.storage.recipients
    }
    /// Returns the single recipient if there is exactly one, otherwise `""`.
    pub fn get_only_recipient(&self) -> &str {
        if self.storage.recipients.len() == 1 {
            &self.storage.recipients[0]
        } else {
            ""
        }
    }
    /// Returns the Postfix queue ID (from milter macro `i`).
    pub fn get_id(&self) -> &str {
        &self.storage.id
    }
    /// Returns the full parsed message for advanced access via `mail_parser`.
    pub fn get_message(&self) -> &mail_parser::Message<'_> {
        &self.msg
    }
    /// Returns the value of any header by name.
    // Explicit lifetime required: HeaderName::Other takes Cow<'a, str> and the
    // lifetime propagates through the method chain, constraining the return type.
    pub fn get_other_header<'a>(&'a self, name: &'a str) -> &'a str {
        self.msg
            .header(HeaderName::Other(Cow::Borrowed(name)))
            .and_then(|v| v.as_text())
            .unwrap_or("")
    }
    /// Returns the parsed `X-Spam-Score` header value, or `0.0` if missing or invalid.
    pub fn get_spam_score(&self) -> f32 {
        self.msg
            .header(HeaderName::Other(Cow::Borrowed("X-Spam-Score")))
            .and_then(|v| v.as_text())
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(0f32)
    }
    /// Returns the email address from the `Sender:` header.
    pub fn get_header_sender_address(&self) -> &str {
        self.msg
            .header(HeaderName::Sender)
            .and_then(|v| v.as_address())
            .and_then(|v| v.as_list())
            .and_then(|v| v.first())
            .and_then(|v| v.address())
            .unwrap_or("")
    }
    /// Returns the remote hostname from the first trusted `Received:` header.
    ///
    /// The `good_domain` parameter specifies a domain suffix to identify trusted mail servers
    /// (e.g., `.mx.example.com`). Headers are scanned until one with a matching `by` field is found.
    pub fn get_remote_name(&self, good_domain: &str) -> String {
        if let Some(r) = self.get_trusted_received_header(good_domain) {
            r.from
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or("".to_string())
        } else {
            "".to_string()
        }
    }
    /// Returns `(hostname, IP, reverse_DNS)` from the first trusted `Received:` header.
    ///
    /// See [`get_remote_name`](Self::get_remote_name) for `good_domain` semantics.
    pub fn get_remote(&self, good_domain: &str) -> (String, String, String) {
        if let Some(r) = self.get_trusted_received_header(good_domain) {
            let from_name = r
                .from
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or("".to_string());
            let from_ip = r
                .from_ip
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or("".to_string());
            let from_iprev = r
                .from_iprev
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or("".to_string());
            (from_name, from_ip, from_iprev)
        } else {
            ("".to_string(), "".to_string(), "".to_string())
        }
    }

    /// Returns the MTA macros
    pub fn get_macros(&self) -> &HashMap<String, String> {
        &self.storage.macros
    }

    fn remove_enclosing_brackets(s: &str) -> &str {
        if s.starts_with('[') && s.ends_with(']') {
            &s[1..s.len() - 1]
        } else {
            s
        }
    }

    /// Returns the client name and address from the MTA "_" macro
    pub fn get_client_name_and_address(&self) -> (&str, &str) {
        match self.storage.macros.get("_") {
            Some(s) => {
                // "github.molgen.mpg.de [141.14.220.169]"
                // "unknown [141.80.232.51]"
                let mut split = s.split(' ');
                match split.next() {
                    Some(name) => match split.next() {
                        Some(ip) => (name, Self::remove_enclosing_brackets(ip)),
                        None => (name, ""),
                    },
                    None => ("", ""),
                }
            }
            None => ("", ""),
        }
    }

    /// Returns an iterator over all `Received:` headers in the message.
    pub fn get_received_header_iter(&self) -> impl Iterator<Item = &mail_parser::Received<'_>> {
        self.msg.headers().iter().filter_map(|h| {
            if let mail_parser::HeaderValue::Received(r) = &h.value {
                // r: &Box<Received<'_>>
                Some(r.as_ref())
            } else {
                None
            }
        })
    }

    /// Returns an iterator over `Received:` headers starting from the first trusted one.
    ///
    /// Skips headers until finding one where the `by` field ends with `good_domain`.
    pub fn get_trusted_received_header_iter(
        &self,
        good_domain: &str,
    ) -> impl Iterator<Item = &mail_parser::Received<'_>> {
        self.get_received_header_iter().skip_while(move |r| {
            if let Some(mail_parser::Host::Name(by)) = &r.by
                && by.ends_with(good_domain)
            {
                false
            } else {
                true
            }
        })
    }
    /// Returns the first trusted `Received:` header, or `None` if not found.
    pub fn get_trusted_received_header<'a>(
        &'a self,
        good_domain: &str,
    ) -> Option<&'a mail_parser::Received<'a>> {
        self.get_trusted_received_header_iter(good_domain).next()
    }

    /// Returns an iterator over all IP addresses from `Received:` headers.
    pub fn received_ip_iter(&self) -> impl Iterator<Item = IpAddr> {
        self.msg
            .header_values(HeaderName::Received)
            .filter_map(|h| {
                if let mail_parser::HeaderValue::Received(r) = h
                    && let Some(ip) = r.from_ip
                {
                    Some(ip)
                } else {
                    None
                }
            })
    }

    /// Returns an iterator over IP addresses from trusted `Received:` headers only.
    pub fn foreign_ip_iter(&self, good_domain: &str) -> impl Iterator<Item = IpAddr> {
        self.get_trusted_received_header_iter(good_domain)
            .filter_map(|r| r.from_ip)
    }

    /// Returns an iterator over all attachments
    pub fn attachments(&self) -> impl Iterator<Item = &MessagePart<'_>> + Sync + Send {
        self.msg.attachments()
    }

    /// Logs a message to stderr with the queue ID prefix.
    pub fn log(&self, msg: &str) {
        eprintln!("{}: {}", self.storage.id, msg);
    }

    /// Logs an acceptance message and returns [`ClassifyResult::Accept`].
    #[must_use]
    pub fn accept(&self, msg: &str) -> ClassifyResult {
        self.log(&format!("{} ({})", ClassifyResult::Accept.uc(), msg));
        ClassifyResult::Accept
    }

    /// Logs a quarantine message and returns [`ClassifyResult::Quarantine`].
    #[must_use]
    pub fn quarantine(&self, msg: &str) -> ClassifyResult {
        self.log(&format!("{} ({})", ClassifyResult::Quarantine.uc(), msg));
        ClassifyResult::Quarantine
    }

    /// Logs a discard message and returns [`ClassifyResult::Discard`].
    #[must_use]
    pub fn discard(&self, msg: &str) -> ClassifyResult {
        self.log(&format!("{} ({})", ClassifyResult::Discard.uc(), msg));
        ClassifyResult::Discard
    }

    /// Logs `log_msg` to stderr and returns [`ClassifyResult::RejectWithMsg`]. `client_msg` is sent
    /// to the client with the fixed extended status code "550 5.7.1". It needs to be a valid SMTP
    /// error text (printable ASCII). '%' characters are allowed and don't have special meaning,
    /// The necessary conversion to '%%' for the milter wire protocol is done by the library.
    ///
    /// `client_msg` is silently truncated to max 200 characters when sent to the MUA. A longer message
    /// seems unreasonable and might trigger bugs in Postfix [^1] and remote clients.
    ///
    /// [^1]: Probably not. Reason: Wietse Zweitze Venema the Great.
    #[must_use]
    pub fn reject_with_message<T: Into<Cow<'static, [u8]>>>(
        &self,
        log_msg: &str,
        client_msg: T,
    ) -> ClassifyResult {
        let client_msg = client_msg.into();
        self.log(&format!(
            "{} ({}) \"{}\"",
            ClassifyResult::Reject.uc(),
            log_msg,
            String::from_utf8_lossy(&client_msg)
        ));
        ClassifyResult::RejectWithMsg(client_msg)
    }

    /// Logs a rejection message and returns [`ClassifyResult::RejectWithMsg`].
    /// The client reply has the message "Message refused (MSG_ID)" which is better
    /// understandable that the default "Command rejected" message from
    /// Postfix we would get from a [`ClassifyResult::Reject`].
    /// The MSG_ID can be used to locate further information from the mail log.
    #[must_use]
    pub fn reject(&self, log_msg: &str) -> ClassifyResult {
        let client_msg = [b"Message refused (", self.get_id().as_bytes(), b")"].concat();
        self.reject_with_message(log_msg, client_msg)
    }
}

/// The result of classifying an email message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassifyResult {
    /// Accept the email for delivery.
    Accept,
    /// Reject the email with a 5xx error to the sender.
    Reject,
    /// Reject the email with "550 5.7.1" and a custom text part. See
    /// [`MailInfo::reject_with_message`] for some constraints on the message.
    RejectWithMsg(Cow<'static, [u8]>),
    /// Accept but hold the email in Postfix quarantine.
    Quarantine,
    /// Discard
    Discard,
}

impl ClassifyResult {
    /// Returns the uppercase string representation (`"ACCEPT"`, `"REJECT"`, `"REJECT_WITH_MSG"`, or `"QUARANTINE"`).
    pub fn uc(self) -> &'static str {
        match self {
            ClassifyResult::Accept => "ACCEPT",
            ClassifyResult::Reject => "REJECT",
            ClassifyResult::RejectWithMsg(_) => "REJECT_WITH_MSG",
            ClassifyResult::Quarantine => "QUARANTINE",
            ClassifyResult::Discard => "DISCARD",
        }
    }
}

/// Configuration for the milter daemon.
///
/// Use [`Config::builder()`] to create a new configuration.
#[derive(Clone)]
pub struct Config {
    full_mail_classifier: Option<Arc<dyn ClassifyEmail + Send + Sync>>,
    dkim_signer: Option<Arc<DkimSigner>>,
}

impl Config {
    /// Creates a new [`ConfigBuilder`] for constructing a configuration.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// Whether `name` is a header field DKIM signing will actually use, so
    /// the daemon can avoid capturing headers signing will never look at
    /// (and does no work at all when no signer is configured).
    pub(crate) fn dkim_wants_header(&self, name: &str) -> bool {
        self.dkim_signer
            .as_ref()
            .is_some_and(|s| s.wants_header(name))
    }
}

/// Builder for constructing a [`Config`].
///
/// # Example
///
/// ```ignore
/// let classifier = FullEmailFnClassifier::new(my_classify_fn);
/// let config = Config::builder()
///     .full_mail_classifier(&classifier)
///     .build();
/// ```
#[derive(Default)]
pub struct ConfigBuilder {
    full_mail_classifier: Option<Arc<dyn ClassifyEmail + Send + Sync>>,
    dkim_signer: Option<Arc<DkimSigner>>,
}

impl ConfigBuilder {
    pub fn full_mail_classifier_arc(
        mut self,
        classifier: Arc<dyn ClassifyEmail + Send + Sync>,
    ) -> Self {
        self.full_mail_classifier = Some(classifier);
        self
    }
    /// Configures DKIM signing of outgoing mail. See [`DkimSigner`].
    pub fn dkim_signer(mut self, signer: DkimSigner) -> Self {
        self.dkim_signer = Some(Arc::new(signer));
        self
    }
    /// Builds the final [`Config`].
    pub fn build(self) -> Config {
        Config {
            full_mail_classifier: self.full_mail_classifier,
            dkim_signer: self.dkim_signer,
        }
    }
}

fn classify_mail(config: &Config, storage: &MailInfoStorage) -> ClassifyResult {
    if let Some(ref arg) = config.full_mail_classifier {
        let classifier: &dyn ClassifyEmail = arg.as_ref();
        let r = MessageParser::default().parse(&storage.mail_buffer);
        if let Some(msg) = r {
            let mail_info = MailInfo { storage, msg };
            classifier.classify(&mail_info)
        } else {
            eprintln!(
                "{}: ACCEPT (because of failure to parse message)",
                storage.id,
            );
            ClassifyResult::Accept
        }
    } else {
        eprintln!("{}: ACCEPT (no classifier configured)", storage.id);
        ClassifyResult::Accept
    }
}

/// Computes the `DKIM-Signature` header value for a message, if a
/// [`DkimSigner`] is configured. Signing failures are logged (queue-ID
/// prefixed) and never propagated: a signing bug must never cause mail
/// loss or bounces, so the mail is still delivered, just unsigned.
pub(crate) fn dkim_sign(config: &Config, storage: &MailInfoStorage) -> Option<Vec<u8>> {
    let signer = config.dkim_signer.as_ref()?;
    let body = &storage.mail_buffer[storage.header_end..];
    match signer.sign(&storage.dkim_header_pairs, body, storage.body_is_truncated) {
        Ok(value) => Some(value.into_bytes()),
        Err(e) => {
            eprintln!("{}: DKIM signing failed: {e}", storage.id);
            None
        }
    }
}

type ClassifyFunctionWithCtx<C> = fn(&C, &MailInfo) -> ClassifyResult;

/// Trait for implementing email classifiers.
pub trait ClassifyEmail {
    /// Classifies the given email and returns the classification decision.
    fn classify(&self, mail_info: &MailInfo) -> ClassifyResult;
}

/// General purpose classifier
///
/// Use [`EmailClassifier::builder()`] to construct a new classifier.
pub struct EmailClassifier<C> {
    user_ctx: C,
    f: Option<ClassifyFunctionWithCtx<C>>,
}

impl<C> ClassifyEmail for EmailClassifier<C> {
    fn classify(&self, mail_info: &MailInfo) -> ClassifyResult {
        if let Some(f) = self.f {
            f(&self.user_ctx, mail_info)
        } else {
            mail_info.accept("no classifier function registered")
        }
    }
}

/// Builder for constructing a [`EmailClassifier`]
///
/// Create the builder with [`EmailClassifier::builder()`]
pub struct EmailClassifierBuilder<C> {
    user_ctx: C,
    f: Option<ClassifyFunctionWithCtx<C>>,
}

impl<C> EmailClassifierBuilder<C> {
    /// Build the final [`EmailClassifier`]
    pub fn build(self) -> EmailClassifier<C> {
        EmailClassifier {
            user_ctx: self.user_ctx,
            f: self.f,
        }
    }
    /// Register the callback function to classify the received email
    pub fn classify_fn(mut self, f: ClassifyFunctionWithCtx<C>) -> Self {
        self.f = Some(f);
        self
    }
}

impl<C> EmailClassifier<C> {
    /// Create a new [`EmailClassifierBuilder`] for constructing a new [`EmailClassifier`]
    ///
    /// `user_ctx` is moved into the builder so that the lifetime can be
    /// managed thread-safely by the library.
    ///
    /// If `user_ctx` is not really needed, the unit type (`()`) can be used.
    ///
    pub fn builder(user_ctx: C) -> EmailClassifierBuilder<C> {
        EmailClassifierBuilder { user_ctx, f: None }
    }
}

impl ConfigBuilder {
    /// Set the classifier
    pub fn email_classifier<T>(mut self, classifier: T) -> Self
    where
        T: ClassifyEmail + Send + Sync + 'static,
    {
        self.full_mail_classifier = Some(Arc::new(classifier));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dkim_signer() -> DkimSigner {
        let pem = dkim::tests::get_test_private_key_pem();
        DkimSigner::from_pkcs8_pem(pem, "example.com", "sel1").unwrap()
    }

    #[test]
    fn dkim_sign_declares_l_when_truncated() {
        let config = Config::builder().dkim_signer(test_dkim_signer()).build();

        let mut storage = MailInfoStorage {
            id: "test".to_string(),
            mail_buffer: b"From: a@example.com\r\n\r\n".to_vec(),
            dkim_header_pairs: vec![("From".to_string(), b"a@example.com".to_vec())],
            header_end: 23,
            ..Default::default()
        };

        let dkim_value = dkim_sign(&config, &storage).unwrap();
        assert!(!String::from_utf8(dkim_value).unwrap().contains("l="));

        storage.body_is_truncated = true;
        let dkim_value = dkim_sign(&config, &storage).unwrap();
        assert!(String::from_utf8(dkim_value).unwrap().contains("l=0; "));

        let mut storage = MailInfoStorage {
            id: "test".to_string(),
            mail_buffer: b"From: a@example.com\r\n\r\nbody\r\n".to_vec(),
            dkim_header_pairs: vec![("From".to_string(), b"a@example.com".to_vec())],
            header_end: 23,
            ..Default::default()
        };

        let dkim_value = dkim_sign(&config, &storage).unwrap();
        assert!(!String::from_utf8(dkim_value).unwrap().contains("l="));

        storage.body_is_truncated = true;
        let dkim_value = dkim_sign(&config, &storage).unwrap();
        assert!(String::from_utf8(dkim_value).unwrap().contains("l=6; "));
    }

    #[test]
    fn dkim_wants_header_respects_configured_list_and_absence() {
        let config_none = Config::builder().build();
        assert!(!config_none.dkim_wants_header("From"));

        let config = Config::builder().dkim_signer(test_dkim_signer()).build();
        assert!(config.dkim_wants_header("From"));
        assert!(config.dkim_wants_header("subject"));
        assert!(!config.dkim_wants_header("X-Unwanted"));
    }

    #[test]
    fn dkim_not_configured_signs_nothing() {
        let config = Config::builder().build();
        let storage = MailInfoStorage::default();
        assert!(config.dkim_signer.is_none());
        assert!(dkim_sign(&config, &storage).is_none());
    }

    #[test]
    fn parse_001() {
        let storage = MailInfoStorage {
            mail_buffer: std::fs::read("tests/parse_001.eml").unwrap(),
            sender: "sender".to_string(),
            recipients: vec!["recipient".to_string()],
            id: "test".to_string(),
            ..Default::default()
        };

        let mail_info = MailInfo {
            storage: &storage,
            msg: MessageParser::default()
                .parse(&storage.mail_buffer)
                .unwrap(),
        };

        assert_eq!(mail_info.get_sender(), "sender");
        assert_eq!(mail_info.get_only_recipient(), "recipient");
        assert_eq!(mail_info.get_from_address(), "donald.buczek@gmail.com");
        assert_eq!(mail_info.get_from_name(), "Donald Buczek");
        assert_eq!(mail_info.get_header_sender_address(), "");
        assert_eq!(mail_info.get_spam_score(), 0f32);
        assert_eq!(mail_info.get_to_address(), "emil.erpel@entenhausen.org");
        assert_eq!(mail_info.get_to_name(), "Emil Erpel");
        assert_eq!(
            mail_info.get_subject(),
            "Test mit einer relativ langen Header-Zeile, die hoffentlich zum Wrapping führt und dann auch noch mit Umlauten und Emoji 😀"
        );
        assert_eq!(mail_info.get_text(), "😘\r\n");
        assert_eq!(
            mail_info.get_remote_name(".mx.srv.dfn.de"),
            "mail-lj1-f170.google.com"
        );
        let (name, ip, iprev) = mail_info.get_remote(".mx.srv.dfn.de");
        assert_eq!(name, "mail-lj1-f170.google.com");
        assert_eq!(ip, "209.85.208.170");
        assert_eq!(iprev, "mail-lj1-f170.google.com");
        let (name, ip, iprev) = mail_info.get_remote(".junk");
        assert_eq!(name, "");
        assert_eq!(ip, "");
        assert_eq!(iprev, "");
    }

    #[test]
    fn parse_002() {
        let storage = MailInfoStorage {
            mail_buffer: std::fs::read("tests/parse_002.eml").unwrap(),
            sender: "sender".to_string(),
            recipients: vec!["recipients".to_string()],
            id: "test".to_string(),
            ..Default::default()
        };
        let mail_info = MailInfo {
            storage: &storage,
            msg: MessageParser::default()
                .parse(&storage.mail_buffer)
                .unwrap(),
        };
        assert_eq!(
            mail_info.get_subject(),
            "New privacy policy at codeberg.org"
        );
    }

    #[test]
    fn test_only_recipients() {
        let mut storage = MailInfoStorage::default();
        {
            let mail_info = MailInfo {
                storage: &storage,
                msg: mail_parser::Message::default(),
            };
            assert_eq!(mail_info.get_only_recipient(), "");
        }
        storage.recipients.push("foobar1".to_string());
        {
            let mail_info = MailInfo {
                storage: &storage,
                msg: mail_parser::Message::default(),
            };
            assert_eq!(mail_info.get_only_recipient(), "foobar1");
        }
        storage.recipients.push("foobar2".to_string());
        {
            let mail_info = MailInfo {
                storage: &storage,
                msg: mail_parser::Message::default(),
            };
            assert_eq!(mail_info.get_only_recipient(), "");
        }
    }

    #[test]
    fn test_list_id_variants() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"List-Id: My List <list.example.org>\r\n\r\nbody\r\n",
                "list.example.org",
            ),
            (
                b"List-Id: <foo.lists.example.org>\r\n\r\nbody\r\n",
                "foo.lists.example.org",
            ),
            // No angle brackets: the parser puts the value into the name.
            (
                b"List-Id: foo.lists.example.org\r\n\r\nbody\r\n",
                "foo.lists.example.org",
            ),
            (
                b"List-Id: My List\r\n <folded.example.org>\r\n\r\nbody\r\n",
                "folded.example.org",
            ),
            (b"Subject: not a list\r\n\r\nbody\r\n", ""),
        ];
        for (raw, expected) in cases {
            let storage = MailInfoStorage {
                mail_buffer: raw.to_vec(),
                ..Default::default()
            };
            let mail_info = MailInfo {
                storage: &storage,
                msg: MessageParser::default()
                    .parse(&storage.mail_buffer)
                    .unwrap(),
            };
            assert_eq!(
                mail_info.get_list_id(),
                *expected,
                "raw: {}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}
