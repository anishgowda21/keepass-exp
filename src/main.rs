use std::{fs::File, io::Read, process};

use crate::PrintColor::{GREEN, RED};

enum PrintColor {
    RED,
    GREEN,
}

fn print_text(text: &str, color: PrintColor) {
    match color {
        RED => println!("\x1b[31m{}\x1b[0m", text),
        GREEN => println!("\x1b[32m{}\x1b[0m", text),
    }
}

fn check_header(f: &mut File) -> Result<(), String> {
    let mut buf = [0u8; 4];

    if let Err(err) = f.read_exact(&mut buf) {
        return Err(format!("cannot read signature: {err}"));
    }

    print!("Signature 1: ");
    if u32::from_le_bytes(buf) != 0x9AA2D903 {
        print_text("invalid!!", PrintColor::RED);
        return Err(format!("invalid signature"));
    }
    print_text("valid...", PrintColor::GREEN);

    if let Err(err) = f.read_exact(&mut buf) {
        return Err(format!("cannot read signature: {err}"));
    }

    print!("Signature 2: ");
    if u32::from_le_bytes(buf) != 0xB54BFB67 {
        print_text("invalid!!", PrintColor::RED);
        return Err(format!("invalid signature"));
    }
    print_text("valid...", PrintColor::GREEN);

    if let Err(err) = f.read_exact(&mut buf) {
        return Err(format!("cannot read version: {err}"));
    }

    let version = u32::from_le_bytes(buf);
    let high = version >> 16 & 0xFFFF;
    let low = version & 0xFFFF;

    println!("Version: {high}.{low}");

    return Ok(());
}

fn main() {
    let kdbx_file = "dummy.kdbx";
    let mut f = File::open(kdbx_file).unwrap_or_else(|err| {
        eprintln!("Cannot open {} :{}", kdbx_file, err);
        process::exit(1);
    });

    if let Err(err) = check_header(&mut f) {
        eprintln!("{}", err);
        process::exit(1);
    }
}
