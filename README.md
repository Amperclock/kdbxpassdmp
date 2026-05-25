# keepass_dumper.py

Python port of [vdohney/keepass-password-dumper](https://github.com/vdohney/keepass-password-dumper)
(CVE-2023-32784) — all credit for the original C# implementation and the
underlying technique goes to **vdohney**.

The script scans a process memory dump for the leftover render strings that
KeePass 2.x's `SecureTextBoxEx` leaves behind while the user types the
master password, and recovers every character of that password except the
first one. Optionally it then brute-forces the unknown first character
against a KDBX file using `keepassxc-cli`.

## Requirements

- Python 3.10+ (standard library only — no third-party packages)
- `keepassxc-cli` in `$PATH` (only needed for `--kdbx`)

## Installation

On Debian / Ubuntu, install the KeePassXC CLI if you plan to brute-force:

```sh
sudo apt install keepassxc
```

## Usage

```sh
# Recover candidate characters and print them
python3 keepass_dumper.py memory.dmp

# Dump the generated candidate list to a file
python3 keepass_dumper.py memory.dmp -p candidates.txt

# Recover and brute-force the missing first char against a KDBX
python3 keepass_dumper.py memory.dmp --kdbx db.kdbx
```

Run `python3 keepass_dumper.py --help` for the full option list.

## What's different from the original

- Tighter scan filter (printable ASCII by default) to cut false positives.
- Priority-ordered charset (letters → digits → common punctuation → rest)
  so the most likely candidates are tried first.
- mmap-based dump reader, single-line progress bar, quieter output.
