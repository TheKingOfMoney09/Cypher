use cypher::{decrypt_file, encrypt_text};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::time::Instant;

const USAGE: &str = "\
Cypher — authenticated encryption framed as a Gödel number

Usage:
  cypher encode <output_file> [--message-file <path>]
  cypher decode <input_file>
  cypher --help

Input:
  Interactive terminal:
    encode prompts for the secret key (hidden) and a one-line message.
    decode prompts for the secret key (hidden).
  Piped/stdin (non-interactive):
    encode reads the secret key from the first line; everything after that
    line is the message, verbatim (may span multiple lines).
    decode reads the secret key from the first line.

Options:
  --message-file <path>   Read the message verbatim from a UTF-8 file.
  -h, --help              Show this help.
";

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
    if args.len() < 2 {
        eprint!("{USAGE}");
        return Err("missing arguments".to_string());
    }

    match args[0].as_str() {
        "encode" => run_encode(&args[1..]),
        "decode" => run_decode(&args[1..]),
        other => Err(format!("unknown mode '{other}'. Use 'encode' or 'decode'")),
    }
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
