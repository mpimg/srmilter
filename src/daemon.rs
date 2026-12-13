use crate::cli::DaemonArgs;
use crate::milter::constants::*;
use crate::reader_extention::{BufReadExt as _, ReadExt as _};
use crate::{ClassifyResult, Config, MailInfoStorage, classify_mail};
use nix::libc::c_int;
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use socket2::{Domain, Protocol, Socket, Type};
use std::borrow::Cow;
use std::collections::HashMap;
use std::env;
use std::env::VarError;
use std::error::Error;
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read as _, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::FromRawFd as _;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

// https://codeberg.org/glts/indymilter
// https://www.postfix.org/MILTER_README.html
// https://github.com/emersion/go-milter/blob/master/milter-protocol.txt
// https://github.com/emersion/go-milter/blob/master/milter-protocol-extras.txt

static FLAG_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static CHILDREN_CNT: AtomicU16 = AtomicU16::new(0);

fn dup_percent(s: Cow<[u8]>) -> Cow<[u8]> {
    if !s.contains(&b'%') {
        return s;
    }
    let mut out = Vec::with_capacity(s.len() + s.iter().filter(|&&b| b == b'%').count());
    for &b in s.iter() {
        out.push(b);
        if b == b'%' {
            out.push(b'%');
        }
    }
    Cow::Owned(out)
}

#[test]
fn test_dup_percent() {
    assert_eq!(*dup_percent(b"".into()), *b"");
    assert_eq!(*dup_percent(b"xxx".into()), *b"xxx");
    assert_eq!(*dup_percent(b"%xx%x%".into()), *b"%%xx%%x%%");
    let cow1: Cow<[u8]> = Cow::Owned(b"abcdefgh".to_vec());
    let ptr1 = cow1.as_ptr();
    let cow2 = dup_percent(cow1);
    let ptr2 = cow2.as_ptr();
    assert_eq!(*cow2, *b"abcdefgh");
    assert_eq!(ptr1, ptr2);
}

fn truncate_to(s: Cow<[u8]>, max: usize) -> Cow<[u8]> {
    if s.len() <= max {
        s
    } else {
        match s {
            Cow::Borrowed(b) => Cow::Borrowed(&b[..max]),
            Cow::Owned(mut v) => {
                if v.len() > max {
                    v.truncate(max);
                }
                Cow::Owned(v)
            }
        }
    }
}

#[test]
fn test_truncate_to() {
    assert_eq!(*truncate_to(b"".into(), 6), *b"");
    assert_eq!(*truncate_to(b"abcd".into(), 0), *b"");
    assert_eq!(*truncate_to(b"abcd".into(), 6), *b"abcd");
    assert_eq!(*truncate_to(b"abcdefgh".into(), 6), *b"abcdef");
    let cow1: Cow<[u8]> = Cow::Owned(b"abcdefgh".to_vec());
    let ptr1 = cow1.as_ptr();
    let cow2 = truncate_to(cow1, 6);
    let ptr2 = cow2.as_ptr();
    assert_eq!(*cow2, *b"abcdef");
    assert_eq!(ptr1, ptr2);
}

fn process_client(
    config: &Config,
    mut stream_reader: impl BufRead,
    mut stream_writer: impl Write,
    truncate: usize,
) -> Result<(), Box<dyn Error>> {
    let mut data_read_buffer: Vec<u8> = Vec::with_capacity(4096);
    let mut write_buffer: Vec<u8> = Vec::with_capacity(64);

    let mut connect_macros: HashMap<String, String> = HashMap::new();
    let mut storage = MailInfoStorage::default();

    let mut string_buffer = Vec::<u8>::new();

    loop {
        let len = stream_reader.read_u32_be()?;
        if len > 69632 {
            // 65536+4096 bc. postfix milter8.c : #define MILTER_CHUNK_SIZE 65535 /* body chunk size */
            return Err("received line to long (len} > 69632".into());
        }
        stream_reader.read_bytes(len as usize, &mut data_read_buffer)?;
        let mut data_reader = Cursor::new(data_read_buffer);
        let cmd = data_reader.read_char()?;
        match cmd {
            'O' => {
                // ignored:
                // let version = data_reader.read_u32_be()?;
                // let actions = data_reader.read_u32_be()?;
                // let protocol = data_reader.read_u32_be()?;
                write_buffer.clear();
                write_buffer.extend_from_slice(b"O");
                write_buffer.extend_from_slice(&SMFIF_VERSION.to_be_bytes());
                let mut actions = SMFIF_QUARANTINE;
                if config.dkim_signer.is_some() {
                    actions |= SMFIF_ADDHDRS;
                }
                write_buffer.extend_from_slice(&actions.to_be_bytes());
                let mut protocol = SMFIP_NOCONNECT
                    | SMFIP_NOHELO
                    | SMFIP_NR_HDR
                    | SMFIP_NOUNKNOWN
                    | SMFIP_NODATA
                    | SMFIP_SKIP
                    | SMFIP_NR_CONN
                    | SMFIP_NR_MAIL
                    | SMFIP_NR_RCPT
                    | SMFIP_NR_EOH;
                if truncate == 0 {
                    protocol |= SMFIP_NOBODY;
                }
                if truncate == usize::MAX {
                    protocol |= SMFIP_NR_BODY
                }
                write_buffer.extend_from_slice(&protocol.to_be_bytes());
                write_pdu(&mut stream_writer, &write_buffer)?;
                stream_writer.flush()?;
            }
            'D' => {
                let for_cmd = data_reader.read_char()?;
                let macro_map = match for_cmd {
                    'C' => &mut connect_macros,
                    _ => &mut storage.macros,
                };
                loop {
                    let name = data_reader.read_zstring(&mut string_buffer)?;
                    if name.is_empty() {
                        break;
                    }
                    let value = data_reader.read_zstring(&mut string_buffer)?;
                    macro_map.insert(name, value);
                }
                // no reply to SMIC_MACRO
            }
            'M' => {
                storage.sender = data_reader.read_zstring_anglestripped(&mut string_buffer)?;
                // possibly followed by more strings (ESMPT arguments)
                // reply disabled with SMFIP_NR_MAIL
            }
            'R' => {
                storage
                    .recipients
                    .push(data_reader.read_zstring_anglestripped(&mut string_buffer)?);
                // reply disabled with SMFIP_NR_RCPT
            }
            'L' => {
                let name = data_reader.read_zbytes(&mut string_buffer)?.to_vec();
                storage.mail_buffer.extend_from_slice(&name);
                storage.mail_buffer.extend_from_slice(b": ");
                let value = data_reader.read_zbytes(&mut string_buffer)?.to_vec();
                storage.mail_buffer.extend_from_slice(&value);
                storage.mail_buffer.extend_from_slice(b"\r\n");
                // Only capture headers DKIM signing will actually use (and
                // do nothing at all when no signer is configured).
                let name_str = String::from_utf8_lossy(&name);
                if config.dkim_wants_header(&name_str) {
                    storage
                        .dkim_header_pairs
                        .push((name_str.into_owned(), value));
                }
                // reply disabled with SMFIP_NR_HDR
            }
            'N' => {
                storage.mail_buffer.extend_from_slice(b"\r\n");
                storage.header_end = storage.mail_buffer.len();
                // reply disabled with SMFIP_NR_EOH
            }
            'B' => {
                let buffer_space = truncate.saturating_sub(storage.mail_buffer.len());
                let pos = data_reader.position() as usize;
                let data = &data_reader.get_ref()[pos..];
                if data.len() <= buffer_space {
                    storage.mail_buffer.extend_from_slice(data);
                } else {
                    storage
                        .mail_buffer
                        .extend_from_slice(&data[0..buffer_space]);
                }
                if truncate == usize::MAX {
                    // reply disabled with SMFIP_NR_BODY
                } else {
                    if data.len() <= buffer_space {
                        write_pdu(&mut stream_writer, b"c")?; // SMFIR_CONTINUE
                    } else {
                        write_pdu(&mut stream_writer, b"s")?; // SMFIR_SKIP
                        storage.body_is_truncated = true;
                    }
                    stream_writer.flush()?;
                }
            }
            'E' => {
                for (key, value) in &connect_macros {
                    storage.macros.insert(key.clone(), value.clone());
                }
                storage.id = storage
                    .macros
                    .get("i")
                    .map(AsRef::as_ref)
                    .unwrap_or("-")
                    .to_string();
                if truncate == 0 {
                    // We didn't request body, so truncation can't be detected in the 'B' arm.
                    // Although an email with an empty body would not be truncated, we assume it is. We want to
                    // avoid requesting the body anyway because --truncate=0 is used as a privacy feature for
                    // remote smtpd in production.
                    // With --truncate=0 we don't DKIM-sign the body of any email, even not those with empty bodies.
                    storage.body_is_truncated = true;
                }
                let result = classify_mail(config, &storage);
                if matches!(result, ClassifyResult::Accept | ClassifyResult::Quarantine)
                    && let Some(header_value) = crate::dkim_sign(config, &storage)
                {
                    write_buffer.clear();
                    write_buffer.extend_from_slice(b"h"); // SMFIR_ADDHEADER
                    write_buffer.extend_from_slice(b"DKIM-Signature\0");
                    write_buffer.extend_from_slice(&header_value);
                    write_buffer.extend_from_slice(b"\0");
                    write_pdu(&mut stream_writer, &write_buffer)?;
                }
                match result {
                    ClassifyResult::Accept => {
                        write_pdu(&mut stream_writer, b"a")?; // SMFIR_ACCEPT
                    }
                    ClassifyResult::Reject => {
                        write_pdu(&mut stream_writer, b"r")?; // SMFIR_REJECT
                    }
                    ClassifyResult::RejectWithMsg(msg) => {
                        // Silently truncate the message text to max 200 characters. A longer message
                        // seems unreasonable and might trigger bugs in the MUA or remote clients.
                        // Our PDU limit to u32 length would need to be addressed anyway if we'd
                        // allow giant strings.

                        let msg = truncate_to(msg, 200);

                        // Sendmail used '%' for format escapes. Postfix interprets all '%'-formatting
                        // except '%%' as an escape for a single percent sign as a milter error.

                        let msg = dup_percent(msg);

                        write_buffer.clear();
                        write_buffer.extend_from_slice(b"y550 5.7.1 ");
                        write_buffer.extend_from_slice(&msg);
                        write_buffer.extend_from_slice(b"\0");
                        write_pdu(&mut stream_writer, &write_buffer)?;
                    }
                    ClassifyResult::Quarantine => {
                        write_pdu(&mut stream_writer, b"qmilter\0")?; // SMFIR_QUARANTINE
                        write_pdu(&mut stream_writer, b"a")?; // SMFIR_ACCEPT
                    }
                    ClassifyResult::Discard => {
                        write_pdu(&mut stream_writer, b"d")?; // SMFIR_DISCARD
                        write_pdu(&mut stream_writer, b"a")?; // SMFIR_ACCEPT
                    }
                };
                stream_writer.flush()?;
                storage = MailInfoStorage::default();
            }
            'Q' => {
                // no reply to SMFIC_QUIT
                break;
            }
            'A' => {
                storage = MailInfoStorage::default();
                // no reply to SMFIC_ABORT
            }
            _ => {
                let mut rest = Vec::new();
                data_reader.read_to_end(&mut rest)?;
                let rest = String::from_utf8_lossy(&rest);
                eprintln!("unimplemented milter command {cmd} rest {rest}");
                todo!("unimplemented");
            }
        }
        data_read_buffer = data_reader.into_inner();
    }
    Ok(())
}

fn write_pdu(stream_writer: &mut impl Write, data: &[u8]) -> io::Result<()> {
    stream_writer.write_all(&((data.len() as u32).to_be_bytes()))?;
    stream_writer.write_all(data)
}

extern "C" fn handlerfunc(signum: c_int) {
    eprintln!("received signal {signum}");
    FLAG_SHUTDOWN.store(true, Ordering::Relaxed);
}

extern "C" fn handlerfunc_child(_signum: c_int) {
    if let WaitStatus::Exited(_pid, _exit_code) =
        waitpid(Some(Pid::from_raw(-1)), Some(WaitPidFlag::WNOHANG)).unwrap()
        && CHILDREN_CNT.fetch_sub(1, Ordering::Relaxed) == 0
    {
        panic!("children underflow");
    }
}

fn install_signal_handler() {
    unsafe {
        let handler = SigHandler::Handler(handlerfunc);
        let action = SigAction::new(handler, SaFlags::empty(), SigSet::empty());
        sigaction(Signal::SIGTERM, &action).unwrap();
        let action = SigAction::new(handler, SaFlags::empty(), SigSet::empty());
        sigaction(Signal::SIGINT, &action).unwrap();
        let handler = SigHandler::Handler(handlerfunc_child);
        let action = SigAction::new(handler, SaFlags::SA_NOCLDSTOP, SigSet::empty());
        sigaction(Signal::SIGCHLD, &action).unwrap();
    }
}

fn get_listen_fd() -> Result<Option<c_int>, Box<dyn Error>> {
    match env::var("SRMILTER_LISTEN_FD") {
        Err(VarError::NotPresent) => (),
        Err(e) => return Err(e.into()),
        Ok(string) => return Ok(Some(string.parse()?)),
    }
    if env::var_os("LISTEN_FDS").is_some() {
        return Ok(Some(3));
    }
    Ok(None)
}

fn get_listen_socket(args: &DaemonArgs) -> Result<Socket, Box<dyn Error>> {
    if let Some(fd) = get_listen_fd()? {
        return Ok(unsafe { Socket::from_raw_fd(fd) });
    }
    let address: SocketAddr = args.address.parse()?;
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1)?;
    Ok(socket)
}

pub fn daemon(config: &Config, args: &DaemonArgs) -> Result<(), Box<dyn Error>> {
    let listen_socket = get_listen_socket(args)?;

    let thread_state = Arc::new((Mutex::new(0u16), Condvar::new()));

    install_signal_handler();
    loop {
        {
            let (lock, cvar) = thread_state.as_ref();
            let mut count = lock.lock().unwrap();
            while *count >= args.threads_max {
                count = cvar.wait(count).unwrap();
            }
        }
        match listen_socket.accept() {
            Ok((socket, _addr)) => {
                let state_clone = thread_state.clone();

                // Increment thread count
                {
                    let (lock, _) = state_clone.as_ref();
                    let mut count = lock.lock().unwrap();
                    *count += 1;
                }

                let stream: TcpStream = socket.into();
                let thread_config = config.clone();
                let truncate = args.truncate;
                thread::spawn(move || {
                    let reader = BufReader::new(&stream);
                    let writer = BufWriter::new(&stream);
                    if let Err(e) = process_client(&thread_config, reader, writer, truncate) {
                        eprintln!("thread error: {e}");
                    }
                    // Decrement count and signal
                    let (lock, cvar) = &*state_clone;
                    let mut count = lock.lock().unwrap();
                    *count -= 1;
                    cvar.notify_one();
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            // todo: retry on ENETDOWN, EPROTO, ENOPROTOOPT... see accept(2)
            Err(e) => return Err(format!("accept: {e}").into()),
        }
        if FLAG_SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
    }

    // Wait for active threads to complete
    {
        let (lock, cvar) = thread_state.as_ref();
        let mut count = lock.lock().unwrap();
        while *count > 0 {
            let result = cvar.wait_timeout(count, Duration::from_secs(1)).unwrap();
            count = result.0;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdu(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn test_process_client_emits_addheader_pdu_for_dkim() {
        let config = dkim_config();

        let mut input = Vec::new();
        input.extend(pdu(b"O"));
        input.extend(message(b"testqueueid", &[], b"E"));
        input.extend(pdu(b"Q"));

        let mut output = Vec::new();
        process_client(&config, Cursor::new(input), &mut output, usize::MAX).unwrap();

        let values = dkim_signature_values(&output);
        assert_eq!(values.len(), 1, "expected exactly one SMFIR_ADDHEADER PDU");
        assert!(values[0].starts_with("v=1; a=rsa-sha256; c=relaxed/relaxed;"));
    }

    #[test]
    fn test_process_client_truncate0_signs_every_message_on_a_connection() {
        use base64::Engine as _;
        use sha2::Digest as _;

        let config = dkim_config();

        // Three messages on one milter connection, the middle one aborted.
        // With --truncate 0 no body is requested, so every signed message
        // must declare l=0 and the empty body hash, not just the first one.
        let mut input = Vec::new();
        input.extend(pdu(b"O"));
        input.extend(message(b"queue1", &[], b"E"));
        input.extend(message(b"queue2", &[], b"A"));
        input.extend(message(b"queue3", &[], b"E"));
        input.extend(pdu(b"Q"));

        let mut output = Vec::new();
        process_client(&config, Cursor::new(input), &mut output, 0).unwrap();

        let values = dkim_signature_values(&output);
        assert_eq!(
            values.len(),
            2,
            "expected one signature per accepted message"
        );
        let empty_bh = base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest([]));
        for value in &values {
            assert!(value.contains("l=0;"), "missing l=0 in {value}");
            assert_eq!(body_hash_tag(value), empty_bh);
        }
    }

    #[test]
    fn test_process_client_partial_truncate_declares_signed_body_length() {
        use base64::Engine as _;
        use sha2::Digest as _;

        let config = dkim_config();

        // --truncate counts headers and body together. Allow the
        // reconstructed header block plus 12 body bytes, so
        // "line one\r\nli" is kept and the incomplete second line must be
        // left out of the signature.
        let header_len = b"From: sender@example.com\r\n\r\n".len();
        let truncate = header_len + 12;

        let mut input = Vec::new();
        input.extend(pdu(b"O"));
        input.extend(message(b"queue1", &[b"line one\r\nline two\r\n"], b"E"));
        input.extend(pdu(b"Q"));

        let mut output = Vec::new();
        process_client(&config, Cursor::new(input), &mut output, truncate).unwrap();

        let values = dkim_signature_values(&output);
        assert_eq!(values.len(), 1);
        assert!(values[0].contains("l=10;"), "missing l=10 in {}", values[0]);
        let expected_bh =
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(b"line one\r\n"));
        assert_eq!(body_hash_tag(&values[0]), expected_bh);
    }

    fn dkim_config() -> Config {
        let pem = crate::dkim::tests::get_test_private_key_pem();
        let signer = crate::DkimSigner::from_pkcs8_pem(pem, "example.com", "sel1").unwrap();
        Config::builder().dkim_signer(signer).build()
    }

    /// The milter commands for one message with a single `From` header and
    /// the given body chunks, up to and including the final `E` or `A`.
    fn message(queue_id: &[u8], body_chunks: &[&[u8]], end: &[u8]) -> Vec<u8> {
        let mut input = Vec::new();
        input.extend(pdu(&[b"DMi\0", queue_id, b"\0"].concat()));
        input.extend(pdu(b"Msender@example.com\0"));
        input.extend(pdu(b"Rrecipient@example.com\0"));
        input.extend(pdu(b"LFrom\0sender@example.com\0"));
        input.extend(pdu(b"N"));
        for chunk in body_chunks {
            input.extend(pdu(&[b"B", *chunk].concat()));
        }
        input.extend(pdu(end));
        input
    }

    /// The values of all `DKIM-Signature` headers added via SMFIR_ADDHEADER
    /// (`h`) PDUs in a daemon response, in order.
    fn dkim_signature_values(output: &[u8]) -> Vec<String> {
        let mut values = Vec::new();
        let mut rest = output;
        while rest.len() >= 4 {
            let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            let payload = &rest[4..4 + len];
            if payload.first() == Some(&b'h') {
                let payload = &payload[1..];
                assert!(payload.starts_with(b"DKIM-Signature\0"));
                assert!(payload.ends_with(b"\0"));
                let value = &payload[b"DKIM-Signature\0".len()..payload.len() - 1];
                values.push(std::str::from_utf8(value).unwrap().to_string());
            }
            rest = &rest[4 + len..];
        }
        values
    }

    fn body_hash_tag(value: &str) -> &str {
        let start = value.find("bh=").unwrap() + 3;
        let end = value[start..].find(';').unwrap() + start;
        &value[start..end]
    }
}
