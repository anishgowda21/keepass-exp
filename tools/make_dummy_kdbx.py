"""Generate a dummy KDBX4 database with fake entries for testing.

Usage:
    python make_dummy_kdbx.py [-o dummy.kdbx] [-p PASSWORD] [-n 5] [--force]
"""

import argparse
import random
import string
from pathlib import Path

from pykeepass import create_database

GROUPS = ["Email", "Banking", "Social", "Servers"]


def fake_password(rng, length=16):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(rng.choice(alphabet) for _ in range(length))


def main():
    parser = argparse.ArgumentParser(description="Create a dummy KDBX file.")
    parser.add_argument("-o", "--output", default="dummy.kdbx")
    parser.add_argument("-p", "--password", default="test1234", help="master password")
    parser.add_argument("-n", "--count", type=int, default=5, help="entries per group")
    parser.add_argument("--force", action="store_true", help="overwrite existing file")
    args = parser.parse_args()

    if Path(args.output).exists() and not args.force:
        parser.error(f"{args.output} already exists (use --force to overwrite)")

    rng = random.Random(42)  # fixed seed: same entry data on every run
    kp = create_database(args.output, password=args.password)

    for name in GROUPS:
        group = kp.add_group(kp.root_group, name)
        for i in range(1, args.count + 1):
            kp.add_entry(
                group,
                title=f"{name} account {i}",
                username=f"user{i}@example.com",
                password=fake_password(rng),
                url=f"https://{name.lower()}{i}.example.com",
                notes=f"Dummy entry {i} in {name}",
            )

    # Edge cases that often break parsers and UIs
    edge = kp.add_group(kp.root_group, "Edge cases")
    nested = kp.add_group(edge, "Nested")

    kp.add_entry(edge, "Empty fields", "", "")
    kp.add_entry(edge, "Unicode ünïcødé 日本語 🔑", "usér", "pässwörd-密码")
    kp.add_entry(edge, "Long values", "u" * 200, "p" * 500, notes="line\n" * 100)
    kp.add_entry(nested, "Nested entry", "nested", fake_password(rng))

    custom = kp.add_entry(
        edge, "Custom fields", "custom", fake_password(rng), tags=["test", "dummy"]
    )
    custom.set_custom_property("API Key", "fake-api-key-123")

    attached = kp.add_entry(edge, "With attachment", "files", fake_password(rng))
    binary_id = kp.add_binary(b"hello from a dummy attachment\n")
    attached.add_attachment(binary_id, "hello.txt")

    # TOTP entries, stored as otpauth:// URIs (the format KeePassXC reads)
    totp = kp.add_group(kp.root_group, "TOTP")
    totp_entries = [
        # title, fake base32 secret, algorithm, digits, period
        ("TOTP default", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30),
        ("TOTP RFC test secret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "SHA1", 8, 30),
        ("TOTP SHA256", "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ", "SHA256", 6, 30),
        ("TOTP 60s period", "NBSWY3DPO5XXE3DEMFXGIZLNN4QHI33U", "SHA1", 6, 60),
    ]
    for title, secret, algorithm, digits, period in totp_entries:
        label = title.replace(" ", "%20")
        uri = (
            f"otpauth://totp/Dummy:{label}?secret={secret}&issuer=Dummy"
            f"&algorithm={algorithm}&digits={digits}&period={period}"
        )
        kp.add_entry(totp, title, "totp@example.com", fake_password(rng), otp=uri)

    kp.save()
    print(f"Wrote {args.output} (master password: {args.password})")


if __name__ == "__main__":
    main()
