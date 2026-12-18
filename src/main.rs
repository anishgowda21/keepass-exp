use std::{collections::BTreeMap, fs::File, io::Read, process};

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const RESET: &str = "\x1b[0m";

// BTreeMap keeps keys sorted, so fields print in ID order
type Fields = BTreeMap<u8, Vec<u8>>;

/// Reads exactly N bytes; `what` is only used in the error message.
fn read_bytes<const N: usize>(f: &mut impl Read, what: &str) -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    f.read_exact(&mut buf)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    Ok(buf)
}

fn check_signature(f: &mut impl Read, name: &str, expected: u32) -> Result<(), String> {
    let sig = u32::from_le_bytes(read_bytes(f, name)?);
    if sig != expected {
        println!("{name}: {RED}invalid!!{RESET}");
        return Err(format!("invalid {name}"));
    }
    println!("{name}: {GREEN}valid{RESET}");
    Ok(())
}

fn check_header(f: &mut impl Read) -> Result<(), String> {
    check_signature(f, "Signature 1", 0x9AA2D903)?;
    check_signature(f, "Signature 2", 0xB54BFB67)?;

    // Version is a u32: low 16 bits = minor, high 16 bits = major
    let minor = u16::from_le_bytes(read_bytes(f, "minor version")?);
    let major = u16::from_le_bytes(read_bytes(f, "major version")?);
    println!("Version: {major}.{minor}");

    if major != 4 {
        return Err(format!("unsupported major version {major}"));
    }
    Ok(())
}

fn read_fields(f: &mut impl Read) -> Result<Fields, String> {
    let mut fields = Fields::new();

    for _ in 0..64 {
        let id = read_bytes::<1>(f, "field ID")?[0];
        let len = u32::from_le_bytes(read_bytes(f, "field length")?);

        if len > 1 << 20 {
            return Err(format!("field {id} too large: {len} bytes"));
        }

        let mut data = vec![0u8; len as usize];
        f.read_exact(&mut data)
            .map_err(|e| format!("cannot read data of field {id}: {e}"))?;

        if id == 0 {
            if data != [0x0D, 0x0A, 0x0D, 0x0A] {
                return Err("invalid end-of-header value".into());
            }
            return Ok(fields);
        }
        fields.insert(id, data);
    }
    Err("too many header fields".into())
}

fn run() -> Result<(), String> {
    let path = "dummy.kdbx";
    let mut f = File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;

    check_header(&mut f)?;
    let fields = read_fields(&mut f)?;

    for (id, data) in &fields {
        println!("{id}: {} bytes", data.len());
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        process::exit(1);
    }
}
