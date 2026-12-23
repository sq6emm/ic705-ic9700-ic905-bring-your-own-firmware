#!/usr/bin/env python3
"""Decode Icom IC-7110 firmware .dat files (e.g. 7110E102.dat / 7110J102.dat).

The IC-7110 container is magic ``DUU\\x99``.  Its header is 0x79 bytes:

  * 0x00..0x03  magic ``44 55 55 99``
  * 0x04..0x40  61-byte ASCII version / compound-version string
  * 0x41..0x78  fourteen little-endian u32 fields (stored/decoded sizes etc.)
  * 0x79..      first stream payload (there is no separate sub-header)

Five payloads (R1..R5) follow in header order.  Every payload is protected by two
reversible stages, both verified byte-for-byte on 7110E102 and 7110J102:

  1. Per-stream plaintext-feedback autokey (i is relative to the stream payload):
         plain[i]  = stored[i] XOR ((prev_plain + i + 0x3b) & 0xff)
         stored[i] = plain[i]  XOR ((prev_plain + i + 0x3b) & 0xff)
     where prev_plain is the preceding plaintext byte, initialized to a per-stream
     IV.  The IV is not stored: it equals the sum (mod 256) of the stream's
     version-subfield bytes of the header's ASCII version field (see
     STREAM_IV_SLICES) — the value the radios compute at update time.  The
     decoder uses that derived IV and, for containers that do not follow the
     scheme, falls back to a search that requires the decrypted stream to be a
     complete Okumura-LZSS stream of the header's declared decoded length that
     consumes the entire stored payload.
  2. Okumura LZSS (4096-byte zero-initialized ring, cursor 0xfee, LSB-first flags
     where 1=literal and 0=2-byte match, len=(hi&0x0f)+3,
     index=lo | ((hi&0xf0)<<4)), terminated by the explicit output length.

Immediately after each payload is a 0x100-byte signature slot: one length byte,
a DER SEQUENCE containing two INTEGERs, then zero padding.  After R5's slot are
0x110 zero bytes and a final 0x102-byte block: the ASCII tag ``EY`` followed by
another 0x100-byte signature slot.  The signatures were verified externally to be
ECDSA secp384r1 over SHA-384: each stream slot signs SHA-384 of that stream's
stored bytes, and the ``EY`` slot signs SHA-384 of the whole file except the
final slot (``[0, size-0x100)``), all with one Icom public key embedded in the
console and station firmware (identical in E and J).  They are carried through
unchanged by the decoder and are not verified here.

No firmware is included; supply your own .dat from Icom's official update.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

MAGIC = b"DUU\x99"
HEADER_SIZE = 0x79
VERSION_OFFSET = 0x04
VERSION_SIZE = 0x3D            # offsets 0x04..0x40 inclusive
FIELDS_OFFSET = 0x41
FIELD_COUNT = 14
FEEDBACK_CONSTANT = 0x3B
STREAM_NAMES = ("R1", "R2", "R3", "R4", "R5")
# Friendly output names for the streams, from what each stream actually is
# (established by the updater analysis): R1 is the console unit's MAIN CPU,
# R2 the console's MAIN DSP, R3 the station unit (RF CPU), R4 the station's
# RF DSP/RF FPGA complex, R5 the GPS firmware.  Naming matches the IC-705
# decoder's style ('main', 'dsp', ...).
STREAM_DISPLAY_NAMES = {"R1": "console", "R2": "maindsp", "R3": "station",
                        "R4": "rfdsp", "R5": "gps"}


def display_name(stream):
    """Output name for a stream ('console', 'maindsp', 'station', 'rfdsp', 'gps')."""
    return STREAM_DISPLAY_NAMES.get(stream, stream)


def resolve_stream_name(name):
    """Resolve a stream name given as 'Rn' or as its display name to 'Rn'."""
    if name in STREAM_NAMES:
        return name
    for rn, disp in STREAM_DISPLAY_NAMES.items():
        if name == disp:
            return rn
    raise ValueError(
        f"unknown stream {name!r} (choose from "
        + ", ".join(f"{rn}/{disp}" for rn, disp in STREAM_DISPLAY_NAMES.items()) + ")")
# Field index of (stored_size, decoded_size) for each stream.  R1 occupies
# fields 0..3 because fields 2/3 describe its upper (font) region split.
STREAM_FIELD_INDEX = {"R1": 0, "R2": 4, "R3": 6, "R4": 8, "R5": 10}
# Source of each stream's autokey initial feedback (IV): the IV is the sum,
# mod 256, of a slice of the 61-byte ASCII version field — exactly what the
# radios compute at update time (verified against the updater code of both
# units).  Slice layout (offsets into the version field, illustrated with
# "3.11-E001.00-0002.022.002.70-E002.103.022.002.0120158    0.00"):
#   [0:8]   console app     "3.11-E00"      -> R1 seed 0x95 ("-J00" -> 0x9a)
#   [8:16]  boot/config     "1.00-000"      (no stream uses it)
#   [16:24] MAIN DSP        "2.022.00"      -> R2 seed 0x82
#   [24:32] station app     "2.70-E00"      -> R3 seed 0x99 ("-J00" -> 0x9e)
#   [32:48] RF DSP          "2.103.02"+"2.002.01" -> R4 seed 0x05
#   [48:57] GPS             "20158    "     -> R5 seed 0x80
#   [57:61]                 "0.00"
STREAM_IV_SLICES = {"R1": (0, 8), "R2": (16, 24), "R3": (24, 32), "R4": (32, 48),
                    "R5": (48, 57)}


def derive_stream_iv(version_raw, stream):
    """Derive one stream's autokey IV from the header's version field.

    The IV equals ``sum(version_raw[start:end]) & 0xff`` for the stream's
    version-subfield slice (see STREAM_IV_SLICES).  This is the value the
    radios compute when updating; the decoder falls back to a validated
    search if a container does not follow this scheme.
    """
    start, end = STREAM_IV_SLICES[stream]
    return sum(version_raw[start:end]) & 0xFF
SIGNATURE_SLOT_SIZE = 0x100
POST_R5_PADDING_SIZE = 0x110
R6_TAG = b"EY"
R6_SIZE = 2 + SIGNATURE_SLOT_SIZE
MAX_OUTPUT = 64 * 1024 * 1024

FIELD_LABELS = (
    "R1_stored_size", "R1_decoded_size", "R1_split_offset", "R1_split_size",
    "R2_stored_size", "R2_decoded_size",
    "R3_stored_size", "R3_decoded_size",
    "R4_stored_size", "R4_decoded_size",
    "R5_stored_size", "R5_decoded_size",
    "unknown_12", "unknown_13",
)


def autokey_decode(stored, initial_feedback):
    """Decode one autokey stream.  Returns ``(plain, final_feedback)``.

    The counter is stream-relative (i = 0 at payload start) and the feedback is
    the previous *plaintext* byte.
    """
    out = bytearray(len(stored))
    prev = initial_feedback & 0xFF
    i = 0
    for b in stored:
        prev = b ^ ((prev + i + FEEDBACK_CONSTANT) & 0xFF)
        out[i] = prev
        i += 1
    return bytes(out), prev


def autokey_encode(plain, initial_feedback):
    """Encode one autokey stream (exact inverse of :func:`autokey_decode`).

    Returns ``(stored, final_feedback)``.
    """
    out = bytearray(len(plain))
    prev = initial_feedback & 0xFF
    i = 0
    for p in plain:
        out[i] = p ^ ((prev + i + FEEDBACK_CONSTANT) & 0xFF)
        prev = p
        i += 1
    return bytes(out), prev


def lzss_decompress(data, expected):
    """Okumura LZSS decoder (4096-byte ring, cursor 0xfee, LSB-first flags).

    Returns ``(image, consumed)`` and raises ``ValueError`` if the input is
    truncated before ``expected`` output bytes are produced.
    """
    if not 0 <= expected <= MAX_OUTPUT:
        raise ValueError("unreasonable LZSS output length")
    if expected == 0:
        return b"", 0
    ring = bytearray(4096)
    cursor = 0xFEE
    pos = 0
    flags = 0
    out = bytearray()
    n = len(data)
    while len(out) < expected:
        flags >>= 1
        if not flags & 0x100:
            if pos >= n:
                raise ValueError("truncated LZSS flag byte")
            flags = data[pos] | 0xFF00
            pos += 1
        if flags & 1:
            if pos >= n:
                raise ValueError("truncated LZSS literal")
            v = data[pos]
            pos += 1
            out.append(v)
            ring[cursor] = v
            cursor = (cursor + 1) & 4095
        else:
            if pos + 1 >= n:
                raise ValueError("truncated LZSS match")
            lo = data[pos]
            hi = data[pos + 1]
            pos += 2
            index = lo | ((hi & 0xF0) << 4)
            length = (hi & 0x0F) + 3
            remaining = expected - len(out)
            if length > remaining:
                length = remaining
            dist = (cursor - index) & 4095
            if dist >= length and index + length <= 4096 and cursor + length <= 4096:
                # Common non-overlapping, non-wrapping case: bulk copy.
                seg = ring[index:index + length]
                out += seg
                ring[cursor:cursor + length] = seg
                cursor = (cursor + length) & 4095
            else:
                for j in range(length):
                    v = ring[(index + j) & 4095]
                    out.append(v)
                    ring[cursor] = v
                    cursor = (cursor + 1) & 4095
    return bytes(out), pos


def _align_up(value, alignment=0x10):
    return (value + alignment - 1) & ~(alignment - 1)


# Application blob lives at image offset 0x10000 (memory 0x18010000): an
# 8-byte header [magic][decompressed_length] then the Okumura stream.
APP_HEADER = 0x10000
# Blob magics seen so far (R1 main app, R3 second app image).  Anything else
# still gets a warning but is decompressed anyway.
KNOWN_APP_MAGICS = {0x00244284, 0x0005067C}


def synthesize_stream_elf(image, label="R1"):
    """Build a 32-bit ARM executable ELF for one decoded firmware stream.

    Locates the application blob header at image offset ``0x10000`` (memory
    ``0x18010000``), reads the declared decompressed length at ``+4`` and
    Okumura-decompresses the blob at ``+8``.  Emits an ELF whose three sections
    are all RX (read + execute, **not** writable):

      FLASH @ 0x18000000   the entire decoded firmware image of this stream
      BOOT  @ 0x20004000   image[0x4000:0x5000] (the boot stub)
      .text @ 0x20005000   the decompressed application

    A decompiler (e.g. Ghidra) can then load all three loadable views with the
    correct memory layout.  Prints a warning (to stderr) when the blob magic is
    not one of the known Icom magics.  Returns the ELF file contents as bytes.
    """
    if len(image) < APP_HEADER + 8:
        raise ValueError(f"{label} image too small to contain the application blob header")
    magic = struct.unpack_from("<I", image, APP_HEADER)[0]
    if magic not in KNOWN_APP_MAGICS:
        print(
            f"warning: {label}: unexpected application blob magic {magic:#010x} "
            f"at offset {APP_HEADER:#x}; attempting decompression anyway",
            file=sys.stderr)
    out_len = struct.unpack_from("<I", image, APP_HEADER + 4)[0]
    if not 0 < out_len <= MAX_OUTPUT:
        raise ValueError(f"unreasonable application decompressed length {out_len:#x}")
    text, _ = lzss_decompress(image[APP_HEADER + 8:], out_len)

    # name, addr, data
    sections = [
        ("FLASH", 0x18000000, bytes(image)),
        ("BOOT", 0x20004000, bytes(image[0x4000:0x4000 + 0x1000])),
        (".text", 0x20005000, text),
    ]
    entry = 0x18000000          # firmware image base (FLASH)
    rx = 0x6                    # SHF_ALLOC(2) | SHF_EXECINSTR(4); no SHF_WRITE
    pf_rx = 0x5                 # PF_R(4) | PF_X(1); no PF_W

    shstr = b"\x00FLASH\x00BOOT\x00.text\x00.shstrtab\x00"
    name_off = {"FLASH": 1, "BOOT": 7, ".text": 12, ".shstrtab": 18}

    ehsize = 52
    phentsize = 32
    phnum = len(sections)
    phoff = ehsize
    data_off = _align_up(phoff + phnum * phentsize)

    phdrs = []
    shdrs = []
    blob_parts = []
    # NULL section header
    shdrs.append((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    cur = data_off
    for name, addr, data in sections:
        cur = _align_up(cur)
        phdrs.append((1, cur, addr, addr, len(data), len(data), pf_rx, 0x1000))
        shdrs.append((name_off[name], 1, rx, addr, cur, len(data), 0, 0, 0x10, 0))
        blob_parts.append((cur, data))
        cur += len(data)
    shstr_off = _align_up(cur)
    shoff = _align_up(shstr_off + len(shstr), 4)
    shnum = 1 + len(sections) + 1
    shstrndx = shnum - 1
    # .shstrtab section header
    shdrs.append((name_off[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))

    # ELF header
    e_ident = bytes([0x7F, 0x45, 0x4C, 0x46, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident, 2, 40, 1, entry, phoff, shoff, 0x05000000,
        ehsize, phentsize, phnum, 40, shnum, shstrndx)

    ph = b"".join(
        struct.pack("<IIIIIIII", p_type, p_off, p_va, p_pa, p_fsz, p_msz, p_fl, p_al)
        for (p_type, p_off, p_va, p_pa, p_fsz, p_msz, p_fl, p_al) in phdrs)
    sh = b"".join(
        struct.pack("<IIIIIIIIII", *s) for s in shdrs)

    total = shoff + len(sh)
    out = bytearray(total)
    out[0:len(ehdr)] = ehdr
    out[phoff:phoff + len(ph)] = ph
    for off, data in blob_parts:
        out[off:off + len(data)] = data
    out[shstr_off:shstr_off + len(shstr)] = shstr
    out[shoff:shoff + len(sh)] = sh
    return bytes(out)


def _candidate_feedbacks(stored):
    """Yield candidate IVs for the stream, most likely first.

    The first plaintext byte is an LZSS flag byte.  Icom's streams start with
    0xef (ARM vector table prefix) or 0xff (first eight tokens literals); those
    are tried first, then every other possible first flag byte is attempted.
    """
    if not stored:
        return
    first_stored = stored[0]
    seen = set()
    ordered_flags = [0xEF, 0xFF]
    ordered_flags.extend(v for v in range(256) if v not in (0xEF, 0xFF))
    for first_plain in ordered_flags:
        iv = ((first_stored ^ first_plain) - FEEDBACK_CONSTANT) & 0xFF
        if iv not in seen:
            seen.add(iv)
            yield iv


def recover_initial_feedback(stored, expected_size):
    """Recover the autokey IV by exact LZSS output/consumption validation."""
    if not stored:
        raise ValueError("empty stream")
    for iv in _candidate_feedbacks(stored):
        clear, _ = autokey_decode(stored, iv)
        try:
            image, used = lzss_decompress(clear, expected_size)
        except ValueError:
            continue
        if used == len(stored):
            return iv
    raise ValueError("could not recover a valid autokey IV for stream")


def decode_stream(stored, expected_size, initial_feedback=None, verify_roundtrip=True):
    """Decode one stored stream.

    Returns ``(image, clear_stream, initial_feedback, final_feedback)``.  The
    stream must produce exactly ``expected_size`` bytes and consume the whole
    stored payload; otherwise ``ValueError`` is raised.
    """
    if not 0 < expected_size <= MAX_OUTPUT:
        raise ValueError("unreasonable decoded stream size")
    if not stored:
        raise ValueError("empty stream")
    if initial_feedback is None:
        candidates = _candidate_feedbacks(stored)
    else:
        candidates = (initial_feedback & 0xFF,)
    last_error = None
    for iv in candidates:
        clear, final_feedback = autokey_decode(stored, iv)
        try:
            image, used = lzss_decompress(clear, expected_size)
        except ValueError as exc:
            last_error = exc
            continue
        if used != len(stored):
            last_error = ValueError(
                f"LZSS consumed {used} of {len(stored)} stored bytes")
            continue
        if verify_roundtrip:
            rebuilt, _ = autokey_encode(clear, iv)
            if rebuilt != stored:
                raise ValueError("autokey encode/decode round-trip mismatch")
        return image, clear, iv, final_feedback
    if last_error is not None:
        raise ValueError("stream did not validate: " + str(last_error))
    raise ValueError("stream did not validate")


def _read_der_tlv(buf, pos=0):
    if pos + 2 > len(buf):
        raise ValueError("truncated DER TLV")
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or pos + count > len(buf):
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > len(buf):
        raise ValueError("truncated DER value")
    return tag, buf[pos:pos + length], pos + length


def parse_signature_slot(slot):
    """Parse a 0x100-byte signature slot (length byte + DER SEQUENCE + zeros)."""
    if len(slot) != SIGNATURE_SLOT_SIZE:
        raise ValueError("signature slot must be 0x100 bytes")
    if not any(slot):
        return {"present": False, "slot_size": len(slot), "slot_padding_zero": True}
    der_length = slot[0]
    if der_length == 0 or 1 + der_length > len(slot):
        raise ValueError("invalid signature length byte")
    der = slot[1:1 + der_length]
    tag, body, end = _read_der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("signature is not a single DER SEQUENCE")
    integers = []
    pos = 0
    while pos < len(body):
        itag, value, pos = _read_der_tlv(body, pos)
        if itag != 0x02:
            raise ValueError("signature SEQUENCE contains non-INTEGER")
        integers.append(value)
    if len(integers) != 2:
        raise ValueError("signature SEQUENCE must contain two INTEGERs")
    if any(v == b"" for v in integers):
        raise ValueError("empty signature INTEGER")
    padding = slot[1 + der_length:]
    return {
        "present": True,
        "slot_size": len(slot),
        "der_length": der_length,
        "der_hex": der.hex(),
        "der_sha256": hashlib.sha256(der).hexdigest(),
        "sequence_ok": True,
        "integer_lengths": [len(v) for v in integers],
        "integers_hex": [v.hex() for v in integers],
        "slot_padding_zero": all(b == 0 for b in padding),
    }


def parse_container(data):
    """Parse the IC-7110 header, five stream spans, signature slots and R6 block."""
    if len(data) < HEADER_SIZE or data[:4] != MAGIC:
        raise ValueError("not an IC-7110 container (magic DUU\\x99 missing)")
    version_raw = data[VERSION_OFFSET:VERSION_OFFSET + VERSION_SIZE]
    try:
        version_text = version_raw.decode("ascii")
    except UnicodeDecodeError:
        version_text = version_raw.decode("latin1", "replace")
    version = version_text[:8].strip()
    compound_version = version_text.rstrip(" \x00")
    fields = struct.unpack_from("<%dI" % FIELD_COUNT, data, FIELDS_OFFSET)
    if fields[1] != fields[2] + fields[3]:
        raise ValueError("R1 split fields do not sum to R1 decoded size")
    pos = HEADER_SIZE
    streams = {}
    for name in STREAM_NAMES:
        field_index = STREAM_FIELD_INDEX[name]
        stored_size = fields[field_index]
        decoded_size = fields[field_index + 1]
        if not 0 < decoded_size <= MAX_OUTPUT:
            raise ValueError(f"unreasonable decoded size for {name}")
        offset = pos
        payload_end = offset + stored_size
        sig_offset = payload_end
        sig_end = sig_offset + SIGNATURE_SLOT_SIZE
        if sig_end > len(data):
            raise ValueError(f"container truncated while reading {name}")
        sig = parse_signature_slot(data[sig_offset:sig_end])
        sig["offset"] = sig_offset
        streams[name] = {
            "offset": offset,
            "stored_size": stored_size,
            "decoded_size": decoded_size,
            "signature_offset": sig_offset,
            "signature_slot_size": SIGNATURE_SLOT_SIZE,
            "signature": sig,
        }
        pos = sig_end
    pad_offset = pos
    expected_size = pad_offset + POST_R5_PADDING_SIZE + R6_SIZE
    if expected_size != len(data):
        raise ValueError(
            f"unexpected container size {len(data):#x}; expected {expected_size:#x}")
    if any(data[pad_offset:pad_offset + POST_R5_PADDING_SIZE]):
        raise ValueError("non-zero padding between R5 signature slot and R6")
    r6_offset = pad_offset + POST_R5_PADDING_SIZE
    tag = data[r6_offset:r6_offset + 2]
    if tag != R6_TAG:
        raise ValueError(f"unexpected R6 tag {tag!r}")
    r6_sig_offset = r6_offset + 2
    r6_sig = parse_signature_slot(
        data[r6_sig_offset:r6_sig_offset + SIGNATURE_SLOT_SIZE])
    r6_sig["offset"] = r6_sig_offset
    r6 = {
        "offset": r6_offset,
        "tag": tag.decode("ascii"),
        "tag_hex": tag.hex(),
        "signature_offset": r6_sig_offset,
        "signature_slot_size": SIGNATURE_SLOT_SIZE,
        "signature": r6_sig,
    }
    return {
        "magic": MAGIC,
        "version": version,
        "compound_version": compound_version,
        "version_raw_hex": version_raw.hex(),
        "size": len(data),
        "payload_offset": HEADER_SIZE,
        "fields": list(fields),
        "field_labels": dict(zip(FIELD_LABELS, fields)),
        "r1_split": {"offset": fields[2], "size": fields[3]},
        "streams": streams,
        "post_r5_padding": {"offset": pad_offset, "size": POST_R5_PADDING_SIZE},
        "r6": r6,
    }


def parse_r1_fonts(image, split_offset):
    """Return metadata for length-prefixed sfnt fonts in R1's upper region."""
    fonts = []
    pos = split_offset
    while pos + 4 <= len(image):
        length = struct.unpack_from("<I", image, pos)[0]
        if length < 4 or pos + 4 + length > len(image):
            break
        blob = image[pos + 4:pos + 4 + length]
        if blob[:4] not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
            break
        fonts.append({
            "offset": pos,
            "prefix_length": length,
            "sfnt": blob[:4].hex(),
            "sha256": hashlib.sha256(blob).hexdigest(),
        })
        pos += 4 + length
    return fonts


def _write_artifact(outdir, name, data, records):
    path = outdir / name
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError("Refusing to overwrite changed artifact: " + str(path))
    else:
        path.write_bytes(data)
    record = {
        "file": name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    records.append(record)
    return record


def decode(source, directory=None, save_clear=True, verify_roundtrip=True):
    """Decode every IC-7110 stream and optionally write images + manifest."""
    source = Path(source)
    raw = source.read_bytes()
    container = parse_container(raw)
    outdir = None
    if directory is not None:
        outdir = Path(directory)
        outdir.mkdir(parents=True, exist_ok=True)
    records = []
    streams_manifest = {}
    decoded_images = {}
    version_raw = raw[VERSION_OFFSET:VERSION_OFFSET + VERSION_SIZE]
    for name in STREAM_NAMES:
        info = container["streams"][name]
        offset = info["offset"]
        stored = raw[offset:offset + info["stored_size"]]
        derived_iv = derive_stream_iv(version_raw, name)
        iv_source = "version_subfield_sum"
        try:
            image, clear, iv, final_feedback = decode_stream(
                stored, info["decoded_size"], initial_feedback=derived_iv,
                verify_roundtrip=verify_roundtrip)
        except ValueError:
            iv_source = "search"
            image, clear, iv, final_feedback = decode_stream(
                stored, info["decoded_size"], verify_roundtrip=verify_roundtrip)
        decoded_images[name] = image
        stream_manifest = {
            "offset": offset,
            "offset_hex": hex(offset),
            "stored_size": len(stored),
            "decoded_size": len(image),
            "lzss_consumed": len(stored),
            "initial_feedback": iv,
            "initial_feedback_hex": hex(iv),
            "initial_feedback_source": iv_source,
            "final_feedback": final_feedback,
            "first_plaintext_byte": clear[0],
            "stored_sha256": hashlib.sha256(stored).hexdigest(),
            "clear_sha256": hashlib.sha256(clear).hexdigest(),
            "decoded_sha256": hashlib.sha256(image).hexdigest(),
            "signature_offset": info["signature_offset"],
            "signature_offset_hex": hex(info["signature_offset"]),
            "signature": info["signature"],
        }
        if outdir is not None:
            image_name = f"{display_name(name)}.bin"
            clear_name = f"{display_name(name)}.clear.bin"
            _write_artifact(outdir, image_name, image, records)
            stream_manifest["artifact"] = image_name
            if save_clear:
                _write_artifact(outdir, clear_name, clear, records)
                stream_manifest["clear_artifact"] = clear_name
        streams_manifest[display_name(name)] = stream_manifest
    if outdir is not None:
        for elf_name in ("R1", "R3"):
            disp = display_name(elf_name)
            if len(decoded_images[elf_name]) < APP_HEADER + 8:
                # Synthetic/test images too small to hold the application blob:
                # skip the ELF instead of failing the whole decode.
                streams_manifest[disp]["elf_artifact"] = None
                continue
            elf_record = _write_artifact(
                outdir, f"{disp}.elf",
                synthesize_stream_elf(decoded_images[elf_name], label=disp), records)
            streams_manifest[disp]["elf_artifact"] = f"{disp}.elf"
            streams_manifest[disp]["elf_sha256"] = elf_record["sha256"]
    r6 = container["r6"]
    r6_raw = raw[r6["offset"]:r6["offset"] + R6_SIZE]
    r6_manifest = {
        "offset": r6["offset"],
        "offset_hex": hex(r6["offset"]),
        "size": R6_SIZE,
        "tag": r6["tag"],
        "tag_hex": r6["tag_hex"],
        "signature_offset": r6["signature_offset"],
        "signature_offset_hex": hex(r6["signature_offset"]),
        "signature": r6["signature"],
        "sha256": hashlib.sha256(r6_raw).hexdigest(),
    }
    fields = container["fields"]
    header_fields = [
        {
            "index": i,
            "offset": FIELDS_OFFSET + 4 * i,
            "offset_hex": hex(FIELDS_OFFSET + 4 * i),
            "label": FIELD_LABELS[i],
            "value": fields[i],
            "value_hex": hex(fields[i]),
        }
        for i in range(FIELD_COUNT)
    ]
    fonts = parse_r1_fonts(decoded_images["R1"], container["r1_split"]["offset"])
    manifest = {
        "source": source.name,
        "source_size": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_md5": hashlib.md5(raw).hexdigest(),
        "format": {
            "magic": "44 55 55 99",
            "version": container["version"],
            "compound_version": container["compound_version"],
            "header_size": HEADER_SIZE,
            "payload_offset": HEADER_SIZE,
            "field_count": FIELD_COUNT,
            "fields": header_fields,
            "r1_split": container["r1_split"],
            "post_r5_padding_size": POST_R5_PADDING_SIZE,
        },
        "autokey": {
            "constant": FEEDBACK_CONSTANT,
            "counter_basis": "stream-relative index i=0 at payload start",
            "feedback": "previous plaintext byte",
            "initial_feedback_source": "sum of the stream's version-subfield bytes "
                                       "(validated by exact decoded length and full "
                                       "LZSS input consumption, with search fallback)",
        },
        "lzss": {
            "window": 4096,
            "ring_initial_cursor": 0xFEE,
            "flag_order": "LSB-first",
            "flags": "1=literal, 0=2-byte match",
            "match_length": "(hi & 0x0f) + 3",
            "match_index": "lo | ((hi & 0xf0) << 4)",
            "termination": "explicit decoded length",
        },
        "streams": streams_manifest,
        "r6": r6_manifest,
        "embedded_fonts": {"R1": fonts},
        "artifacts": records,
        "notes": [
            "Every payload decrypts and consumes its entire stored length; decoded sizes equal the header fields.",
            "R1's upper 0x3c0000 bytes begin at the header's R1 split offset 0xc00000 and contain two length-prefixed TrueType fonts.",
            "Streams: R1=console MAIN CPU, R2=console MAIN DSP, R3=station (RF CPU), R4=station RF DSP/RF FPGA, R5=GPS. R2/R4/R5 payloads and their signatures are byte-identical between E and J; R1/R3 are variant-specific.",
            "Signature slots are ECDSA secp384r1/SHA-384 signatures (verified externally): each stream slot signs its stored bytes, the EY slot signs [0, size-0x100); one Icom public key in both units, both editions; they cannot be regenerated without Icom's private key.",
        ],
    }
    if outdir is not None:
        (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    ap = argparse.ArgumentParser(description="Decode an Icom IC-7110 firmware .dat.")
    ap.add_argument("source")
    ap.add_argument("outdir", nargs="?", default=None)
    ap.add_argument("--no-clear", action="store_true",
                    help="do not write the post-autokey .clear.bin streams")
    args = ap.parse_args()
    result = decode(args.source, args.outdir, save_clear=not args.no_clear)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
