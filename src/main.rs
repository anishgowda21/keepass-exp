use std::{
    collections::{BTreeMap, HashMap},
    env, fs,
    io::{Cursor, Read},
    process,
};

use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use argon2::{
    Algorithm::{Argon2d, Argon2id},
    Argon2, Params, Version,
};
use flate2::read::GzDecoder;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const RESET: &str = "\x1b[0m";

const MAX_HEADER_SIZE: u32 = 1 << 20;
const MAX_BLOCK_SIZE: u32 = 64 << 20;

// UUIDs from the KDBX spec
const AES256: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
const CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];
const AES_KDF: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];
const ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];

// BTreeMap keeps keys sorted, so fields print in ID order
type Fields = BTreeMap<u8, Vec<u8>>;
type VariantDict = HashMap<String, Vec<u8>>;
type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug)]
enum Cipher {
    Aes256,
    ChaCha20,
}

#[derive(Debug)]
enum Compression {
    None,
    Gzip,
}

#[derive(Debug)]
enum Argon2Variant {
    D,
    Id,
}

#[derive(Debug)]
enum Kdf {
    Aes {
        salt: [u8; 32],
        rounds: u64,
    },
    Argon2 {
        variant: Argon2Variant,
        version: u32,
        salt: Vec<u8>,
        iterations: u32,
        memory: u32,
        parallelism: u32,
    },
}

#[derive(Debug)]
struct Header {
    cipher: Cipher,
    compression: Compression,
    master_seed: [u8; 32],
    iv: Vec<u8>,
    kdf: Kdf,
    raw: Vec<u8>, // every header byte, signature 1 through end field
    sha256: [u8; 32],
    hmac: [u8; 32],
}

struct Keys {
    cipher: [u8; 32],
    hmac_base: [u8; 64],
}

struct InnerHeader {
    stream_cipher: u32,
    stream_key: Vec<u8>,
    binaries: Vec<(u8, Vec<u8>)>,
}

/// Reads exactly N bytes; `what` is only used in the error message.
fn read_bytes<const N: usize>(f: &mut impl Read, what: &str) -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    f.read_exact(&mut buf)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    Ok(buf)
}

fn read_sized(f: &mut impl Read, what: &str, max_size: u32) -> Result<Vec<u8>, String> {
    let len = u32::from_le_bytes(read_bytes(f, what)?);
    if len > max_size {
        return Err(format!("{what} too large: {len} bytes"));
    }

    let mut data = vec![0u8; len as usize];
    f.read_exact(&mut data)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    Ok(data)
}

fn to_array<const N: usize>(value: Option<&Vec<u8>>, name: &str) -> Result<[u8; N], String> {
    let v = value.ok_or_else(|| format!("missing {name}"))?;
    v.as_slice()
        .try_into()
        .map_err(|_| format!("{name} must be {N} bytes, got {}", v.len()))
}

fn check_signature(f: &mut impl Read, name: &str, expected: u32) -> Result<(), String> {
    let sig = u32::from_le_bytes(read_bytes(f, name)?);
    if sig != expected {
        return Err(format!("invalid {name}"));
    }
    Ok(())
}

fn check_header(f: &mut impl Read) -> Result<(), String> {
    check_signature(f, "Signature 1", 0x9AA2D903)?;
    check_signature(f, "Signature 2", 0xB54BFB67)?;

    // Version is a u32: low 16 bits = minor, high 16 bits = major
    let _minor = u16::from_le_bytes(read_bytes(f, "minor version")?);
    let major = u16::from_le_bytes(read_bytes(f, "major version")?);

    if major != 4 {
        return Err(format!("unsupported major version {major}"));
    }
    Ok(())
}

fn compare_sha256(raw: &[u8], hash: &[u8]) -> Result<(), String> {
    if Sha256::digest(raw).as_slice() != hash {
        return Err("header SHA-256 mismatch".into());
    }
    Ok(())
}

fn verify_hmac(keys: &Keys, index: u64, parts: &[&[u8]], stored: &[u8]) -> Result<(), String> {
    let mut hasher = Sha512::new();
    hasher.update(index.to_le_bytes());
    hasher.update(keys.hmac_base);
    let key = hasher.finalize();

    let mut mac = HmacSha256::new_from_slice(&key).map_err(|e| format!("invalid HMAC key: {e}"))?;

    for part in parts {
        mac.update(part);
    }

    mac.verify_slice(stored).map_err(|_| "HMAC mismatch".into())
}

fn derive_keys(password: &str, header: &Header) -> Result<Keys, String> {
    let composit_key = Sha256::digest(Sha256::digest(password));
    let transformed: [u8; 32] = match &header.kdf {
        Kdf::Argon2 {
            variant,
            version,
            salt,
            iterations,
            memory,
            parallelism,
        } => {
            let algo = match variant {
                Argon2Variant::D => Argon2d,
                Argon2Variant::Id => Argon2id,
            };

            let ver = match version {
                16 => Version::V0x10,
                19 => Version::V0x13,
                _ => return Err("unsupported argon2 version.".into()),
            };
            let params = Params::new(memory / 1024, *iterations, *parallelism, Some(32))
                .map_err(|e| format!("key transform error: {e}"))?;
            let argon2 = Argon2::new(algo, ver, params);
            let mut out = [0u8; 32];
            argon2
                .hash_password_into(&composit_key, salt, &mut out)
                .map_err(|e| format!("key transform error: {e}"))?;
            out
        }
        _ => return Err("AES-KDF not supported yet".into()),
    };

    let mut hasher256 = Sha256::new();
    hasher256.update(&header.master_seed);
    hasher256.update(&transformed);
    let cipher_key = hasher256.finalize();

    let mut hasher512 = Sha512::new();
    hasher512.update(&header.master_seed);
    hasher512.update(&transformed);
    hasher512.update([1]);
    let hmac_base_key = hasher512.finalize();

    Ok(Keys {
        cipher: cipher_key.into(),
        hmac_base: hmac_base_key.into(),
    })
}

fn read_fields(f: &mut impl Read) -> Result<Fields, String> {
    let mut fields = Fields::new();

    for _ in 0..64 {
        let id = read_bytes::<1>(f, "field ID")?[0];
        let data = read_sized(f, "field data", MAX_HEADER_SIZE)?;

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

fn read_blocks(f: &mut impl Read, keys: &Keys) -> Result<Vec<u8>, String> {
    let mut ciphertext = Vec::new();
    let mut index = 0;
    loop {
        let hmac = read_bytes::<32>(f, "hmac-sha256")?;
        let mut data = read_sized(f, "Block data", MAX_BLOCK_SIZE)?;
        let size = (data.len() as u32).to_le_bytes();
        verify_hmac(keys, index, &[&index.to_le_bytes(), &size, &data], &hmac)
            .map_err(|_| format!("block {index} is corrupted"))?;

        if data.is_empty() {
            return Ok(ciphertext);
        }

        ciphertext.append(&mut data);
        index += 1;
    }
}

fn read_inner_header(f: &mut impl Read) -> Result<InnerHeader, String> {
    let mut stream_cipher = None;
    let mut stream_key = None;
    let mut binaries = Vec::new();
    loop {
        let id = read_bytes::<1>(f, "inner header ID")?[0];
        let mut data = read_sized(f, "inner header data", MAX_BLOCK_SIZE)?;

        match id {
            0 => break,
            1 => {
                stream_cipher = Some(u32::from_le_bytes(to_array(
                    Some(&data),
                    "inner stream cipher",
                )?))
            }
            2 => stream_key = Some(data),
            3 => {
                if data.is_empty() {
                    return Err("empty binary in inner header".into());
                }

                let flags = data.remove(0);
                binaries.push((flags, data));
            }
            _ => return Err(format!("unsupported id {} in inner header", id)),
        }
    }

    Ok(InnerHeader {
        stream_cipher: stream_cipher.ok_or("missing inner stream cipher")?,
        stream_key: stream_key.ok_or("missing inner stream key")?,
        binaries,
    })
}

fn parse_variant_dict(data: &[u8]) -> Result<VariantDict, String> {
    let mut r = data;
    let version = u16::from_le_bytes(read_bytes(&mut r, "variant dict version")?);
    if version >> 8 != 1 {
        return Err(format!("unsupported variant dict version {version:#x}"));
    }

    let mut dict = VariantDict::new();

    loop {
        let value_type = read_bytes::<1>(&mut r, "variant type")?[0];
        if value_type == 0 {
            return Ok(dict);
        }

        let name = String::from_utf8(read_sized(&mut r, "variant name", MAX_HEADER_SIZE)?)
            .map_err(|e| format!("invalid variant name: {e}"))?;

        let value = read_sized(&mut r, "variant value", MAX_HEADER_SIZE)?;
        dict.insert(name, value);
    }
}

fn parse_kdf(data: &[u8]) -> Result<Kdf, String> {
    let d = parse_variant_dict(data)?;
    let uuid: [u8; 16] = to_array(d.get("$UUID"), "KDF UUID")?;

    match uuid {
        AES_KDF => Ok(Kdf::Aes {
            salt: to_array(d.get("s"), "KDF salt")?,
            rounds: u64::from_le_bytes(to_array(d.get("R"), "KDF rounds")?),
        }),
        ARGON2D | ARGON2ID => Ok(Kdf::Argon2 {
            variant: if uuid == ARGON2ID {
                Argon2Variant::Id
            } else {
                Argon2Variant::D
            },
            version: u32::from_le_bytes(to_array(d.get("V"), "Argon2 version")?),
            salt: d.get("S").ok_or("missing Argon2 salt")?.clone(),
            iterations: u32::try_from(u64::from_le_bytes(to_array(
                d.get("I"),
                "Argon2 iterations",
            )?))
            .map_err(|_| "Argon2 iterations too large")?,
            memory: u32::try_from(u64::from_le_bytes(to_array(d.get("M"), "Argon2 memory")?))
                .map_err(|_| "Argon2 memory too large")?,
            parallelism: u32::from_le_bytes(to_array(d.get("P"), "Argon2 parallelism")?),
        }),
        _ => Err("unsupported KDF".into()),
    }
}

fn decrypt_payload(mut data: Vec<u8>, header: &Header, keys: &Keys) -> Result<Vec<u8>, String> {
    let decrypted = match header.cipher {
        Cipher::Aes256 => {
            let dec = Aes256CbcDec::new_from_slices(&keys.cipher, &header.iv)
                .map_err(|e| format!("decreptor init error: {e}"))?;
            let plain_len = dec
                .decrypt_padded::<Pkcs7>(&mut data)
                .map_err(|_| "decryption failed (bad padding)")?
                .len();

            data.truncate(plain_len);

            data
        }
        _ => return Err("CHACHA20 is not supported yet".into()),
    };

    let pt: Vec<u8> = match header.compression {
        Compression::Gzip => {
            let mut d = GzDecoder::new(&decrypted[..]);
            let mut out = Vec::new();
            d.read_to_end(&mut out)
                .map_err(|e| format!("gzip decode error: {e}"))?;
            out
        }
        Compression::None => decrypted,
    };

    Ok(pt)
}

fn parse_header(
    fields: &Fields,
    raw: Vec<u8>,
    sha256: [u8; 32],
    hmac: [u8; 32],
) -> Result<Header, String> {
    let cipher = match to_array::<16>(fields.get(&2), "cipher ID")? {
        AES256 => Cipher::Aes256,
        CHACHA20 => Cipher::ChaCha20,
        _ => return Err("unsupported cipher".into()),
    };

    let compression = match u32::from_le_bytes(to_array(fields.get(&3), "compression")?) {
        0 => Compression::None,
        1 => Compression::Gzip,
        n => return Err(format!("unknown compression {n}")),
    };

    let iv = fields.get(&7).ok_or("missing IV")?.clone();
    let expected_iv_len = match cipher {
        Cipher::Aes256 => 16,
        Cipher::ChaCha20 => 12,
    };

    if iv.len() != expected_iv_len {
        return Err(format!(
            "IV must be {expected_iv_len} bytes, got {}",
            iv.len()
        ));
    }

    Ok(Header {
        cipher,
        compression,
        master_seed: to_array(fields.get(&4), "master seed")?,
        iv,
        kdf: parse_kdf(fields.get(&11).ok_or("missing KDF parameters")?)?,
        raw,
        sha256,
        hmac,
    })
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err("usage: keepass-exp <file> <password>".into());
    }

    let path = &args[1];
    let password = &args[2];
    let data = fs::read(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let mut r = Cursor::new(&data);

    check_header(&mut r)?;
    let fields = read_fields(&mut r)?;
    let header_end = r.position() as usize;

    let sha256 = read_bytes(&mut r, "header SHA-256")?;
    let hmac = read_bytes(&mut r, "header HMAC")?;
    let header = parse_header(&fields, data[..header_end].to_vec(), sha256, hmac)?;
    compare_sha256(&header.raw, &header.sha256)?;
    let keys = derive_keys(password, &header)?;
    verify_hmac(&keys, u64::MAX, &[&header.raw], &header.hmac)
        .map_err(|_| "wrong password or corrupted header")?;
    println!("{GREEN}Password Ok{RESET}");
    let ciphertext = read_blocks(&mut r, &keys)?;
    let plaintext = decrypt_payload(ciphertext, &header, &keys)?;
    let mut pt_cur = Cursor::new(&plaintext);
    let inner_header = read_inner_header(&mut pt_cur)?;
    let xml_start = pt_cur.position() as usize;
    let xml = &plaintext[xml_start..];
    fs::write("dump.xml", xml).map_err(|e| format!("cannot write dump: {e}"))?;
    println!("dump.xml written..");
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        process::exit(1);
    }
}
