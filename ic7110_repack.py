#!/usr/bin/env python3
"""Re-pack a modified stream into an Icom IC-7110 firmware .dat container.

The two payload transforms are inverted exactly:

  * ``lzss_compress`` (reused from ic_rza1_repack) produces an Okumura LZSS
    stream with the same ring, cursor and LSB-first flags as the IC-7110.
  * ``autokey_encode`` applies the per-stream plaintext-feedback autokey with
    constant 0x3b.  By default the initial feedback (IV) is derived from the
    header's version field exactly as the radios do (each stream's IV is the
    sum of its version-subfield bytes; see ic7110_decode.STREAM_IV_SLICES) so
    the result is consistent with the radio's de-obfuscation.  Any other IV
    still decodes with the search-based decoder, but is **not** what a radio
    would compute — pass ``--initial-feedback`` only for analysis purposes.

``repack`` updates the stream's stored/decoded size fields in the 0x79-byte
header, rebuilds the five stream spans with their 0x100-byte signature slots,
the 0x110-byte post-R5 padding and the final ``EY`` + 0x100-byte signature
block, and writes the new container.

SIGNATURE LIMITATION: each stream is followed by an ECDSA P-384/SHA-384
signature over its stored bytes, and the final ``EY`` block carries a whole-file
signature over ``[0, size-0x100)`` (verified against the public key embedded in
the radio firmware).  This tool preserves all signature slots verbatim from the
input container.  It cannot generate or update signatures for modified payloads
because that needs Icom's private key.  A modified container therefore decodes
and round-trips structurally, but its signatures (and any radio-side signature
check, which the radios do perform) remain invalid.

No firmware is included; supply your own .dat from Icom's official update.
"""
import argparse
import json
from pathlib import Path
import struct

from ic_rza1_repack import lzss_compress
from ic7110_decode import (
    FIELDS_OFFSET,
    HEADER_SIZE,
    MAX_OUTPUT,
    POST_R5_PADDING_SIZE,
    R6_SIZE,
    SIGNATURE_SLOT_SIZE,
    STREAM_FIELD_INDEX,
    STREAM_NAMES,
    VERSION_OFFSET,
    VERSION_SIZE,
    autokey_encode,
    decode_stream,
    derive_stream_iv,
    display_name,
    parse_container,
    resolve_stream_name,
)


def compress_stream(image, initial_feedback=0):
    """Compress and autokey-encode one decoded image; returns stored bytes."""
    clear = lzss_compress(image)
    stored, _ = autokey_encode(clear, initial_feedback & 0xFF)
    return stored


def repack(source, stream_name, new_image, output, initial_feedback=None,
           r1_split_offset=None):
    """Write a container with ``new_image`` substituted for ``stream_name``.

    Returns the new container bytes.  ``source`` and ``output`` may be paths or
    file-like bytes already supplied; ``new_image`` is a bytes object.  For R1,
    fields 2/3 (the upper/font region offset and size) are adjusted to keep
    ``decoded_size == split_offset + split_size``; pass ``r1_split_offset`` to
    force a particular split offset.  ``initial_feedback`` defaults to the IV
    derived from the header's version field (what the radios compute); pass an
    explicit value only for analysis.
    """
    raw = Path(source).read_bytes()
    container = parse_container(raw)
    stream_name = resolve_stream_name(stream_name)
    if not isinstance(new_image, (bytes, bytearray)):
        raise TypeError("new_image must be bytes")
    new_image = bytes(new_image)
    if not 0 < len(new_image) <= MAX_OUTPUT:
        raise ValueError("new image size is outside the supported range")
    if initial_feedback is None:
        version_raw = raw[VERSION_OFFSET:VERSION_OFFSET + VERSION_SIZE]
        initial_feedback = derive_stream_iv(version_raw, stream_name)

    fields = list(container["fields"])
    field_index = STREAM_FIELD_INDEX[stream_name]
    new_stored = compress_stream(new_image, initial_feedback)
    fields[field_index] = len(new_stored)
    fields[field_index + 1] = len(new_image)
    if stream_name == "R1":
        original_split = container["r1_split"]["offset"]
        if r1_split_offset is None:
            split = original_split if len(new_image) >= original_split else len(new_image)
        else:
            split = int(r1_split_offset)
        if split < 0 or split > len(new_image):
            raise ValueError("R1 split offset must lie within the new R1 image")
        fields[2] = split
        fields[3] = len(new_image) - split

    header = bytearray(raw[:HEADER_SIZE])
    struct.pack_into("<14I", header, FIELDS_OFFSET, *fields)
    out = bytearray(header)
    for name in STREAM_NAMES:
        info = container["streams"][name]
        if name == stream_name:
            blob = new_stored
        else:
            off = info["offset"]
            blob = raw[off:off + info["stored_size"]]
        sig_off = info["signature_offset"]
        out.extend(blob)
        out.extend(raw[sig_off:sig_off + SIGNATURE_SLOT_SIZE])
    pad_off = container["post_r5_padding"]["offset"]
    out.extend(raw[pad_off:pad_off + POST_R5_PADDING_SIZE])
    r6_off = container["r6"]["offset"]
    out.extend(raw[r6_off:r6_off + R6_SIZE])
    result = bytes(out)
    # Validate the rebuilt layout and header size fields immediately.
    parse_container(result)
    Path(output).write_bytes(result)
    return result


def verify(output, stream_name, new_image):
    """Re-decode the target stream from ``output`` and compare it to new_image."""
    raw = Path(output).read_bytes()
    try:
        container = parse_container(raw)
        info = container["streams"][resolve_stream_name(stream_name)]
        stored = raw[info["offset"]:info["offset"] + info["stored_size"]]
        image, _clear, _iv, _final = decode_stream(stored, info["decoded_size"])
    except (KeyError, ValueError):
        return False
    return image == bytes(new_image)


def main():
    ap = argparse.ArgumentParser(description="Re-pack a stream of an Icom IC-7110 .dat.")
    ap.add_argument("source", help="original .dat (provides container + untouched streams)")
    ap.add_argument("stream", help="stream to replace (R1..R5 or console/maindsp/"
                                   "station/rfdsp/gps)")
    ap.add_argument("image", help="decoded image file to pack into <stream>")
    ap.add_argument("output", help="output .dat path")
    ap.add_argument("--initial-feedback", type=lambda s: int(s, 0), default=None,
                    help="autokey IV for the new stream (default: derive from the "
                         "header version field, exactly as the radios do)")
    ap.add_argument("--r1-split", type=lambda s: int(s, 0), default=None,
                    help="optional R1 upper/font region split offset")
    args = ap.parse_args()
    new_image = Path(args.image).read_bytes()
    result = repack(args.source, args.stream, new_image, args.output,
                    args.initial_feedback, args.r1_split)
    ok = verify(args.output, args.stream, new_image)
    print(json.dumps({
        "output": args.output,
        "size": len(result),
        "stream": args.stream,
        "round_trip_ok": ok,
        "signatures_regenerated": False,
        "warning": "All signature slots are preserved verbatim; ECDSA signatures "
                   "for modified payloads cannot be regenerated without Icom's key.",
    }, indent=2))


if __name__ == "__main__":
    main()
