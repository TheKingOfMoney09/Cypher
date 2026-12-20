//! End-to-end CLI tests: run the real `cypher` binary with piped stdin/stdout.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_cypher");
static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Long enough (20 distinct tokens) that two independent random permutations
/// are different with overwhelming probability.
const DISTINCT_MESSAGE: &str = "The quick brown fox jumps over the lazy dog while seven wizards quietly pack bright jade boxes.";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("cypher-cli-{}-{}-{}", std::process::id(), tag, n));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().expect("spawn cypher");
    if let Some(data) = stdin_data {
        let write_result = child.stdin.take().unwrap().write_all(data);
        if let Err(err) = write_result {
            // The process may reject arguments and exit before reading stdin.
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "write stdin: {err}"
            );
        }
    }
    child.wait_with_output().expect("wait for cypher")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Extracts everything after the "Message: " line prefix (preserving any
/// trailing newlines in the message itself).
fn message_from_stdout(out: &str) -> String {
    const MARKER: &str = "Message: ";
    let start = out.find(MARKER).expect("stdout must contain 'Message: '") + MARKER.len();
    let message = &out[start..];
    message.strip_suffix('\n').unwrap_or(message).to_string()
}

fn encode_file(dir: &TempDir, name: &str, key: &str, message: &str) -> PathBuf {
    let path = dir.file(name);
    let mut stdin = Vec::new();
    stdin.extend_from_slice(key.as_bytes());
    stdin.push(b'\n');
    stdin.extend_from_slice(message.as_bytes());
    let out = run(&["encode", path.to_str().unwrap()], Some(&stdin));
    assert!(out.status.success(), "encode failed: {}", stderr(&out));
    assert!(stdout(&out).contains("Encoded "));
    assert!(path.exists());
    path
}

fn decode(path: &Path, key: &str) -> Output {
    let mut stdin = Vec::new();
    stdin.extend_from_slice(key.as_bytes());
    stdin.push(b'\n');
    run(&["decode", path.to_str().unwrap()], Some(&stdin))
}

#[test]
fn roundtrip_short_message() {
    let dir = TempDir::new("short");
    let message = "The quick brown fox jumps over the lazy dog.";
    let file = encode_file(&dir, "secret.godel", "my-secret-key", message);

    let out = decode(&file, "my-secret-key");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Decoded 10 tokens"), "stdout: {text}");
    assert_eq!(message_from_stdout(&text), message);

    // The file starts with the documented magic header.
    let bytes = fs::read(&file).unwrap();
    assert_eq!(&bytes[..8], b"GODELC02");
    assert!(bytes.len() > 24);
}

#[test]
fn roundtrip_preserves_whitespace_and_newlines() {
    let dir = TempDir::new("whitespace");
    // Piped stdin: first line is the key, the rest is the message verbatim.
    let message = "  leading and trailing spaces  \nsecond line\n\ttabbed\n";
    let file = encode_file(&dir, "ws.godel", "k", message);
    let out = decode(&file, "k");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(message_from_stdout(&stdout(&out)), message);
}

#[test]
fn password_with_spaces_is_preserved_and_wrong_key_still_decodes() {
    let dir = TempDir::new("spaces-key");
    let file = encode_file(&dir, "k.godel", "  key with spaces  ", DISTINCT_MESSAGE);
    let out = decode(&file, "  key with spaces  ");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(message_from_stdout(&stdout(&out)), DISTINCT_MESSAGE);

    // Trimming the key must not unlock the original message, but it must still
    // decode to a different message instead of failing.
    let other = decode(&file, "key with spaces");
    assert!(
        other.status.success(),
        "wrong key must still decode: {}",
        stderr(&other)
    );
    let other_text = stdout(&other);
    assert!(other_text.contains("Message: "), "stdout: {other_text}");
    assert_ne!(message_from_stdout(&other_text), DISTINCT_MESSAGE);
}

#[test]
fn roundtrip_empty_message() {
    let dir = TempDir::new("empty");
    let file = encode_file(&dir, "empty.godel", "k", "");
    let out = decode(&file, "k");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert!(stdout(&out).contains("Decoded 0 tokens"));
    assert_eq!(message_from_stdout(&stdout(&out)), "");
}

#[test]
fn roundtrip_unicode_and_special_tokens() {
    let dir = TempDir::new("unicode");
    for (i, message) in [
        "Săptămâna fructelor și legumelor — 日本語 🚀",
        "hello <|endoftext|> world",
    ]
    .into_iter()
    .enumerate()
    {
        let file = encode_file(&dir, &format!("u{i}.godel"), "parola", message);
        let out = decode(&file, "parola");
        assert!(out.status.success(), "decode failed: {}", stderr(&out));
        assert_eq!(message_from_stdout(&stdout(&out)), message);
    }
}

#[test]
fn message_over_256_tokens_roundtrips() {
    let dir = TempDir::new("over256");
    // Regression test for the original 256-token ceiling.
    let message = vec!["the"; 300].join(" ");
    let file = encode_file(&dir, "long.godel", "k", &message);
    let out = decode(&file, "k");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(message_from_stdout(&stdout(&out)), message);
}

#[test]
fn wrong_password_gives_a_different_message_without_blocking() {
    let dir = TempDir::new("wrongkey");
    let file = encode_file(&dir, "secret.godel", "correct-key", DISTINCT_MESSAGE);

    let out = decode(&file, "wrong-key");
    assert!(
        out.status.success(),
        "wrong key must decode, not fail: {}",
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("Decoded "), "stdout: {text}");
    assert!(text.contains("Message: "), "stdout: {text}");
    let wrong_message = message_from_stdout(&text);
    assert_ne!(wrong_message, DISTINCT_MESSAGE);

    // Same wrong key is deterministic for the same file.
    let again = decode(&file, "wrong-key");
    assert!(again.status.success());
    assert_eq!(message_from_stdout(&stdout(&again)), wrong_message);

    // A different wrong key gives another message.
    let other = decode(&file, "another-wrong-key");
    assert!(other.status.success());
    let other_message = message_from_stdout(&stdout(&other));
    assert_ne!(other_message, DISTINCT_MESSAGE);
    assert_ne!(other_message, wrong_message);
}

#[test]
fn wrong_password_on_unicode_still_produces_output() {
    let dir = TempDir::new("wrongkey-unicode");
    let message = "Săptămâna fructelor și legumelor — 日本語 🚀";
    let file = encode_file(&dir, "unicode.godel", "parola", message);
    let out = decode(&file, "altă-parolă");
    assert!(
        out.status.success(),
        "wrong key must decode, not fail: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("Message: "));
}

#[test]
fn corrupted_file_is_rejected() {
    let dir = TempDir::new("corrupt");
    let file = encode_file(&dir, "secret.godel", "k", "corruption test message");

    // Bad magic.
    let mut bytes = fs::read(&file).unwrap();
    bytes[0] ^= 1;
    fs::write(&file, &bytes).unwrap();
    let out = decode(&file, "k");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not a Cypher file"));

    // Truncated header.
    fs::write(&file, &bytes[..12]).unwrap();
    let out = decode(&file, "k");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("truncated"));

    // Header followed by an all-zero Gödel number.
    let mut zero_number = vec![0u8; 24];
    zero_number[..8].copy_from_slice(b"GODELC02");
    fs::write(&file, &zero_number).unwrap();
    let out = decode(&file, "k");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("invalid Gödel number"));
}

#[test]
fn odd_godel_number_is_rejected_as_non_canonical() {
    let dir = TempDir::new("odd-number");
    let file = encode_file(&dir, "secret.godel", "k", "canonical test message");
    let mut bytes = fs::read(&file).unwrap();
    // Flipping the last bit makes N odd; the required factor 2 is missing.
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&file, &bytes).unwrap();
    let out = decode(&file, "k");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not a canonical Gödel number"));
}

#[test]
fn message_too_long_is_rejected_without_writing_output() {
    let dir = TempDir::new("toolong");
    let path = dir.file("too-long.godel");
    let message = "word ".repeat(1200);
    let mut stdin = Vec::new();
    stdin.extend_from_slice(b"k\n");
    stdin.extend_from_slice(message.as_bytes());
    let out = run(&["encode", path.to_str().unwrap()], Some(&stdin));
    assert!(!out.status.success());
    assert!(stderr(&out).contains("message is too long"));
    assert!(!path.exists(), "no output file should be written on error");
}

#[test]
fn message_file_reads_multiline_message_verbatim() {
    let dir = TempDir::new("msgfile");
    let message = "line one\nline two with trailing spaces   \n\nlast line without newline";
    let msg_path = dir.file("message.txt");
    fs::write(&msg_path, message).unwrap();

    let out_path = dir.file("from-file.godel");
    let mut stdin = Vec::new();
    stdin.extend_from_slice(b"file-key\n");
    let out = run(
        &[
            "encode",
            out_path.to_str().unwrap(),
            "--message-file",
            msg_path.to_str().unwrap(),
        ],
        Some(&stdin),
    );
    assert!(out.status.success(), "encode failed: {}", stderr(&out));

    let out = decode(&out_path, "file-key");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(message_from_stdout(&stdout(&out)), message);
}

#[test]
fn empty_key_is_rejected() {
    let dir = TempDir::new("emptykey");
    let path = dir.file("x.godel");
    let out = run(&["encode", path.to_str().unwrap()], Some(b"\nhello"));
    assert!(!out.status.success());
    assert!(stderr(&out).contains("secret key cannot be empty"));
    assert!(!path.exists());
}

#[test]
fn usage_and_help() {
    let help = run(&["--help"], None);
    assert!(help.status.success());
    assert!(stdout(&help).contains("Usage:"));

    let missing = run(&[], None);
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("missing arguments"));

    let bad_mode = run(&["frobnicate", "x"], None);
    assert!(!bad_mode.status.success());
    assert!(stderr(&bad_mode).contains("unknown mode"));
}

fn run_text_mode(mode: &str, key: &str, payload: &str) -> Output {
    let mut stdin = Vec::new();
    stdin.extend_from_slice(key.as_bytes());
    stdin.push(b'\n');
    stdin.extend_from_slice(payload.as_bytes());
    run(&[mode], Some(&stdin))
}

fn encode_text(mode: &str, key: &str, message: &str) -> String {
    let out = run_text_mode(mode, key, message);
    assert!(out.status.success(), "{mode} failed: {}", stderr(&out));
    let encoded = stdout(&out).trim().to_string();
    assert!(!encoded.is_empty(), "{mode} printed nothing on stdout");
    assert!(
        stderr(&out).contains("Encoded "),
        "{mode} stderr: {}",
        stderr(&out)
    );
    encoded
}

#[test]
fn text_number_mode_roundtrips_and_wrong_key_gives_different_message() {
    let number = encode_text("encode-number", "correct-key", DISTINCT_MESSAGE);
    assert!(number.bytes().all(|b| b.is_ascii_digit()));
    assert!(number.len() > 1000, "expected a giant number");

    let out = run_text_mode("decode-number", "correct-key", &number);
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(stdout(&out), DISTINCT_MESSAGE);
    assert!(
        stderr(&out).contains("Decoded "),
        "stderr: {}",
        stderr(&out)
    );

    let wrong = run_text_mode("decode-number", "wrong-key", &number);
    assert!(
        wrong.status.success(),
        "wrong key must decode: {}",
        stderr(&wrong)
    );
    let wrong_text = stdout(&wrong);
    assert_ne!(wrong_text, DISTINCT_MESSAGE);
    assert!(!wrong_text.is_empty());
    assert!(
        stderr(&wrong).contains("Decoded "),
        "stderr: {}",
        stderr(&wrong)
    );

    // Same wrong key is deterministic; another wrong key differs again.
    let again = run_text_mode("decode-number", "wrong-key", &number);
    assert!(again.status.success());
    assert_eq!(stdout(&again), wrong_text);

    let other = run_text_mode("decode-number", "another-wrong-key", &number);
    assert!(other.status.success());
    let other_text = stdout(&other);
    assert_ne!(other_text, DISTINCT_MESSAGE);
    assert_ne!(other_text, wrong_text);
}

#[test]
fn text_base64_mode_roundtrips_and_wrong_key_gives_different_message() {
    let encoded = encode_text("encode-base64", "correct-key", DISTINCT_MESSAGE);
    assert!(
        encoded.starts_with("R09ERUxD"),
        "unexpected Base64 header prefix"
    );
    assert!(
        encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    );

    let out = run_text_mode("decode-base64", "correct-key", &encoded);
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(stdout(&out), DISTINCT_MESSAGE);
    assert!(
        stderr(&out).contains("Decoded "),
        "stderr: {}",
        stderr(&out)
    );

    let wrong = run_text_mode("decode-base64", "wrong-key", &encoded);
    assert!(
        wrong.status.success(),
        "wrong key must decode: {}",
        stderr(&wrong)
    );
    let wrong_text = stdout(&wrong);
    assert_ne!(wrong_text, DISTINCT_MESSAGE);
    assert!(
        stderr(&wrong).contains("Decoded "),
        "stderr: {}",
        stderr(&wrong)
    );
}

#[test]
fn text_number_accepts_line_wrapped_and_padded_text() {
    let message = "Wrap the giant number across lines, with spaces too.";
    let number = encode_text("encode-number", "k", message);
    let wrapped: String = number
        .as_bytes()
        .chunks(53)
        .map(|chunk| format!("  {}\r\n", std::str::from_utf8(chunk).unwrap()))
        .collect();
    let padded = format!("\n\t 000{wrapped} \n");

    let out = run_text_mode("decode-number", "k", &padded);
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(stdout(&out), message);
}

#[test]
fn text_base64_accepts_line_wrapped_text() {
    let message = "Wrap the Base64 output across lines as well.";
    let encoded = encode_text("encode-base64", "k", message);
    let wrapped: String = encoded
        .as_bytes()
        .chunks(47)
        .map(|chunk| format!(" {}\n", std::str::from_utf8(chunk).unwrap()))
        .collect();

    let out = run_text_mode("decode-base64", "k", &wrapped);
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(stdout(&out), message);
}

#[test]
fn text_modes_preserve_whitespace_unicode_and_empty_message() {
    for message in [
        "",
        "  leading and trailing spaces  ",
        "line one\nline two with trailing spaces   \n\nlast line without newline",
        "\ttabs\tand newlines\ninside \n",
        "Săptămâna fructelor și legumelor — 日本語 🚀",
    ] {
        for (encode_mode, decode_mode) in [
            ("encode-number", "decode-number"),
            ("encode-base64", "decode-base64"),
        ] {
            let encoded = encode_text(encode_mode, "parola", message);
            let out = run_text_mode(decode_mode, "parola", &encoded);
            assert!(
                out.status.success(),
                "{decode_mode} failed: {}",
                stderr(&out)
            );
            assert_eq!(stdout(&out), message, "roundtrip via {encode_mode}");
        }
    }
}

#[test]
fn text_base64_mode_handles_more_than_256_tokens() {
    let message = vec!["the"; 300].join(" ");
    let encoded = encode_text("encode-base64", "k", &message);
    let out = run_text_mode("decode-base64", "k", &encoded);
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(stdout(&out), message);
}

#[test]
fn text_modes_reject_malformed_encoded_text() {
    let bad_number = run_text_mode("decode-number", "k", "not-a-number");
    assert!(!bad_number.status.success());
    assert!(stderr(&bad_number).contains("not a valid decimal number"));
    assert!(stdout(&bad_number).is_empty());

    let bad_base64 = run_text_mode("decode-base64", "k", "!!!! not base64 !!!!");
    assert!(!bad_base64.status.success());
    assert!(stderr(&bad_base64).contains("not valid Base64"));
    assert!(stdout(&bad_base64).is_empty());

    let empty_number = run_text_mode("decode-number", "k", "");
    assert!(!empty_number.status.success());
    assert!(stderr(&empty_number).contains("not a valid decimal number"));

    let empty_base64 = run_text_mode("decode-base64", "k", "   \n\t");
    assert!(!empty_base64.status.success());
    assert!(stderr(&empty_base64).contains("not valid Base64"));
}

#[test]
fn text_modes_reject_empty_key_and_extra_arguments() {
    let empty_key = run_text_mode("encode-number", "", "hello");
    assert!(!empty_key.status.success());
    assert!(stderr(&empty_key).contains("secret key cannot be empty"));
    assert!(stdout(&empty_key).is_empty());

    let extra = run(&["encode-number", "unexpected"], Some(b"k\nhello"));
    assert!(!extra.status.success());
    assert!(stderr(&extra).contains("unknown argument 'unexpected'"));

    let extra = run(&["decode-base64", "unexpected"], Some(b"k\nAAAA"));
    assert!(!extra.status.success());
    assert!(stderr(&extra).contains("unknown argument 'unexpected'"));
}

#[test]
fn text_modes_do_not_create_files() {
    let dir = TempDir::new("text-only");
    // Run from an empty directory: text modes must leave it empty.
    let before = fs::read_dir(&dir.path).unwrap().count();
    let out = Command::new(BIN)
        .args(["encode-number"])
        .current_dir(&dir.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"k\nhello text mode")?;
            child.wait_with_output()
        })
        .expect("spawn cypher");
    assert!(out.status.success(), "encode failed: {}", stderr(&out));
    let number = stdout(&out).trim().to_string();

    let out = Command::new(BIN)
        .args(["decode-number"])
        .current_dir(&dir.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(format!("k\n{number}").as_bytes())?;
            child.wait_with_output()
        })
        .expect("spawn cypher");
    assert!(out.status.success(), "decode failed: {}", stderr(&out));
    assert_eq!(stdout(&out), "hello text mode");
    assert_eq!(
        fs::read_dir(&dir.path).unwrap().count(),
        before,
        "text modes must not create files"
    );
}

#[test]
fn ciphertext_differs_each_time() {
    let dir = TempDir::new("randomised");
    let a = encode_file(&dir, "a.godel", "k", "same message");
    let b = encode_file(&dir, "b.godel", "k", "same message");
    assert_ne!(fs::read(&a).unwrap(), fs::read(&b).unwrap());

    // Both still decrypt to the same plaintext.
    for path in [&a, &b] {
        let out = decode(path, "k");
        assert!(out.status.success());
        assert_eq!(message_from_stdout(&stdout(&out)), "same message");
    }
}
