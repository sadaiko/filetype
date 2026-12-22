# filetype

**Find out what a file *really* is — not what its name says.**

`filetype` reads the first bytes of a file (its *magic number*) and identifies the real format. It then compares that with the file's extension and warns you when the name is lying — like a program renamed to `photo.jpg`, or the classic `invoice.pdf.exe` trick.

Written in plain C, no dependencies.

```
$ filetype invoice.pdf.exe
invoice.pdf.exe
  bytes: 7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00
  type: Linux program (ELF)
  WARNING: name says .exe but content is Linux program (ELF)
  WARNING: double extension - looks like .pdf but is really .exe
```

## Why

Extensions are just part of a file name — anyone can change them. Many programs (and people) still trust them. Malware commonly hides behind harmless-looking names such as `document.pdf` or `photo.jpg`, or uses a double extension that shows only the "safe" part when the system hides file extensions.

The first bytes of a file are much harder to fake: a PNG always starts with `89 50 4E 47`, a Linux program with `7F 45 4C 46` (`.ELF`), a Windows program with `4D 5A` (`MZ`). `filetype` checks those.

## Features

- Detects **26 formats** by their magic numbers — images, documents, archives, executables, audio, video, databases and scripts
- Handles signatures that don't start at byte 0 (MP4, WAV, AVI, WEBP)
- **Warns when the extension doesn't match the content**
- **Warns about double extensions** like `report.docx.exe`
- Recognises plain text files (including UTF-8), empty files and unreadable files
- Checks many files at once and prints a summary
- Case-insensitive extensions (`PHOTO.JPG` = `photo.jpg`)

## Build

```bash
gcc -std=c11 -Wall -Werror -O2 filetype.c -o filetype
```

### Install as a command (Linux)

```bash
mkdir -p ~/.local/bin
gcc -std=c11 -Wall -Werror -O2 filetype.c -o ~/.local/bin/filetype
```

Now you can run `filetype` from any folder.

## Usage

```bash
filetype <file> [more files...]

filetype photo.png                 # one file
filetype ~/Downloads/*             # a whole folder
filetype ~/Downloads/* | grep -B3 WARNING   # only the suspicious ones
```

### Example

```
$ filetype f.png fake.pdf notes.txt filetype
f.png
  bytes: 89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52
  type: PNG image
  extension: .png matches

fake.pdf
  bytes: 89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52
  type: PNG image
  WARNING: name says .pdf but content is PNG image

notes.txt
  bytes: 61 68 6F 6A 20 C4 8D 61 75 0A
  type: probably text

filetype
  bytes: 7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00
  type: Linux program (ELF)
  extension: none

checked 4 files, 1 with a lying extension
```

## Supported formats

| Category | Formats |
|---|---|
| Images | PNG, JPEG, GIF, BMP, WEBP, ICO |
| Documents | PDF |
| Archives | ZIP (also DOCX, XLSX, PPTX, ODT, APK, JAR), RAR, 7z, GZIP, XZ, BZIP2 |
| Executables | Linux ELF, Windows EXE/DLL, Java class |
| Audio | MP3, WAV, OGG, FLAC |
| Video | MP4/MOV, AVI, MKV/WebM |
| Other | SQLite database, scripts with a shebang (`#!`) |

Adding a new format is one line in the `sigs[]` table: name, allowed extensions, offset, magic bytes and their length.

## How it works

1. Read the first 512 bytes of the file in binary mode.
2. Compare them against a table of known signatures (each with its own offset and length).
3. If nothing matches, check whether all bytes are printable — then it's probably text.
4. Take the extension after the last `.`, lowercase it, and look it up in the matched type's list of allowed extensions.
5. Look for a second extension before the last one and flag it if it looks harmless (`pdf`, `jpg`, `docx`, …).

## Limitations

- It identifies the **format**, not whether a file is **safe** — a real PDF can still contain malicious JavaScript or exploit a bug in a PDF reader.
- Some formats share a signature: DOCX, XLSX, APK and JAR are all ZIP files inside.
- Formats without a fixed signature (plain text, CSV, many old formats) can only be guessed.

## License

MIT — do whatever you want with it.
