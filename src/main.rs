use cypher::{decrypt_base64, decrypt_file, decrypt_number, encrypt_text};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::time::Instant;

const USAGE: &str = "\
Cypher — key-scrambled Gödel cipher

Usage:
  cypher encode-number
  cypher encode-base64
  cypher decode-number
  cypher decode-base64
  cypher encode <output_file> [--message-file <path>]
  cypher decode <input_file>
  cypher --help

Text modes (no files, all text):
  encode-number | encode-base64
    First stdin line: secret key. Everything after it (verbatim): message.
    Prints the encoded text on stdout; timing/status goes to stderr.
  decode-number | decode-base64
    First stdin line: secret key. Everything after it: encoded text
    (line wraps and spaces in the number or Base64 are ignored).
    Prints the decoded message on stdout; timing/status goes to stderr.

File modes:
  encode <output_file> [--message-file <path>]
    First stdin line (or hidden prompt): secret key. Everything after the
    key line (verbatim): message. Writes binary Cypher payload to the file.
  decode <input_file>
    First stdin line (or hidden prompt): secret key. Prints timing and the
    decoded message to stdout.

Interactive terminal:
  encode prompts for the secret key (hidden) and a one-line message.
  encode-number/base64 do the same and print the encoded text.
  decode prompts for the secret key (hidden).
  decode-number/base64 additionally prompt for the encoded text.

Options:
  --message-file <path>   Read the message verbatim from a UTF-8 file.
  -h, --help              Show this help.
";

#[derive(Clone, Copy)]
enum TextFormat {
    Number,
    Base64,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return Ok(());
    }
    let Some(mode) = args.first() else {
        eprint!("{USAGE}");
        return Err("missing arguments".to_string());
    };

    match mode.as_str() {
        "encode" => {
            if args.len() < 2 {
                return Err("missing output file for 'encode'".to_string());
            }
            run_encode(&args[1..])
        }
        "decode" => {
            if args.len() < 2 {
                return Err("missing input file for 'decode'".to_string());
            }
            run_decode(&args[1..])
        }
        "encode-number" => {
            reject_extra_args(&args, "encode-number")?;
            run_encode_text(TextFormat::Number)
        }
        "encode-base64" => {
            reject_extra_args(&args, "encode-base64")?;
            run_encode_text(TextFormat::Base64)
        }
        "decode-number" => {
            reject_extra_args(&args, "decode-number")?;
            run_decode_text(TextFormat::Number)
        }
        "decode-base64" => {
            reject_extra_args(&args, "decode-base64")?;
            run_decode_text(TextFormat::Base64)
        }
        other => Err(format!("unknown mode '{other}'")),
    }
}

fn reject_extra_args(args: &[String], mode: &str) -> Result<(), String> {
    if let Some(extra) = args.get(1) {
        return Err(format!("unknown argument '{extra}' for '{mode}'"));
    }
    Ok(())
}

/// Encodes a message and prints it as text (giant decimal number or Base64).
fn run_encode_text(format: TextFormat) -> Result<(), String> {
    let tty = io::stdin().is_terminal();
    let password = read_secret(tty)?;
    if password.is_empty() {
        return Err("secret key cannot be empty".to_string());
    }
    let message = read_message(tty)?;

    let started = Instant::now();
    let encrypted = encrypt_text(&password, &message).map_err(|e| e.to_string())?;
    let elapsed = started.elapsed();
    let encoded = match format {
        TextFormat::Number => encrypted.to_number(),
        TextFormat::Base64 => encrypted.to_base64(),
    };

    eprintln!("Encoded {} tokens in {:?}", encrypted.token_count, elapsed);
    println!("{encoded}");
    Ok(())
}

/// Decodes encoded text (giant decimal number or Base64) and prints the message.
fn run_decode_text(format: TextFormat) -> Result<(), String> {
    let tty = io::stdin().is_terminal();
    let password = read_secret(tty)?;
    if password.is_empty() {
        return Err("secret key cannot be empty".to_string());
    }
    let encoded = read_encoded_text(tty)?;

    let started = Instant::now();
    let decrypted = match format {
        TextFormat::Number => decrypt_number(&password, &encoded),
        TextFormat::Base64 => decrypt_base64(&password, &encoded),
    }
    .map_err(|e| e.to_string())?;
    let elapsed = started.elapsed();

    eprintln!("Decoded {} tokens in {:?}", decrypted.token_count, elapsed);

    // In a terminal, add a trailing newline so the prompt does not stick to the
    // message. When piped, write the message bytes exactly (newlines included).
    if io::stdout().is_terminal() {
        println!("{}", decrypted.text);
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(decrypted.text.as_bytes())
            .and_then(|()| stdout.flush())
            .map_err(|e| format!("failed to write decoded message: {e}"))?;
    }
    Ok(())
}

fn run_encode(args: &[String]) -> Result<(), String> {
    let output_path = &args[0];
    let mut message_file: Option<&str> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--message-file" => {
                let Some(path) = args.get(i + 1) else {
                    return Err("--message-file requires a path".to_string());
                };
                if message_file.replace(path.as_str()).is_some() {
                    return Err("--message-file may only be given once".to_string());
                }
                i += 2;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let tty = io::stdin().is_terminal();
    let password = read_secret(tty)?;
    if password.is_empty() {
        return Err("secret key cannot be empty".to_string());
    }

    let message = match message_file {
        Some(path) => fs::read_to_string(path)
            .map_err(|e| format!("failed to read message file '{path}': {e}"))?,
        None => read_message(tty)?,
    };

    let started = Instant::now();
    let encrypted = encrypt_text(&password, &message).map_err(|e| e.to_string())?;
    let elapsed = started.elapsed();

    fs::write(output_path, &encrypted.data)
        .map_err(|e| format!("failed to write '{output_path}': {e}"))?;

    println!("Encoded {} tokens in {:?}", encrypted.token_count, elapsed);
    println!("Saved {} bytes to {}", encrypted.data.len(), output_path);
    Ok(())
}

fn run_decode(args: &[String]) -> Result<(), String> {
    let input_path = &args[0];
    if args.len() > 1 {
        return Err(format!("unknown argument '{}'", args[1]));
    }

    let tty = io::stdin().is_terminal();
    let password = read_secret(tty)?;
    if password.is_empty() {
        return Err("secret key cannot be empty".to_string());
    }

    let data = fs::read(input_path).map_err(|e| format!("failed to read '{input_path}': {e}"))?;

    let started = Instant::now();
    let decrypted = decrypt_file(&password, &data).map_err(|e| e.to_string())?;
    let elapsed = started.elapsed();

    println!("Decoded {} tokens in {:?}", decrypted.token_count, elapsed);
    println!("Message: {}", decrypted.text);
    Ok(())
}

/// Reads one line and strips only the trailing line ending. Leading/trailing
/// spaces and tabs are preserved.
fn read_line_exact() -> io::Result<Option<String>> {
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line)?;
    if read == 0 {
        return Ok(None);
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(Some(line))
}

fn read_secret(tty: bool) -> Result<String, String> {
    if tty {
        rpassword::prompt_password("Enter secret key: ")
            .map_err(|e| format!("failed to read secret key: {e}"))
    } else {
        match read_line_exact().map_err(|e| format!("failed to read secret key: {e}"))? {
            Some(line) => Ok(line),
            None => Err("no secret key provided on stdin".to_string()),
        }
    }
}

fn read_message(tty: bool) -> Result<String, String> {
    if tty {
        print!("Enter message: ");
        io::stdout().flush().ok();
        match read_line_exact().map_err(|e| format!("failed to read message: {e}"))? {
            Some(line) => Ok(line),
            None => Ok(String::new()),
        }
    } else {
        let mut message = String::new();
        io::stdin()
            .read_to_string(&mut message)
            .map_err(|e| format!("failed to read message from stdin: {e}"))?;
        Ok(message)
    }
}

fn read_encoded_text(tty: bool) -> Result<String, String> {
    if tty {
        print!("Enter encoded text: ");
        io::stdout().flush().ok();
        match read_line_exact().map_err(|e| format!("failed to read encoded text: {e}"))? {
            Some(line) => Ok(line),
            None => Err("no encoded text provided".to_string()),
        }
    } else {
        let mut encoded = String::new();
        io::stdin()
            .read_to_string(&mut encoded)
            .map_err(|e| format!("failed to read encoded text from stdin: {e}"))?;
        Ok(encoded)
    }
}
