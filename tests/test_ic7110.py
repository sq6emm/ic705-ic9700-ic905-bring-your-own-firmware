import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
ROOT = REPO.parent
E_PATH = ROOT / "7110E102.dat"
J_PATH = ROOT / "7110J102.dat"

from ic_rza1_repack import lzss_compress
from ic7110_decode import (
    FEEDBACK_CONSTANT,
    HEADER_SIZE,
    MAGIC,
    POST_R5_PADDING_SIZE,
    R6_SIZE,
    SIGNATURE_SLOT_SIZE,
    STREAM_FIELD_INDEX,
    STREAM_NAMES,
    autokey_decode,
    autokey_encode,
    decode,
    decode_stream,
    derive_stream_iv,
    lzss_decompress,
    parse_container,
    parse_signature_slot,
)
from ic7110_repack import repack, verify

REAL_VERSION_E = b"3.11-E001.00-0002.022.002.70-E002.103.022.002.0120158    0.00"
REAL_VERSION_J = b"3.11-J001.00-0002.022.002.70-J002.103.022.002.0120158    0.00"


def _sig_slot(value=1):
    der = bytes([0x30, 0x06, 0x02, 0x01, value & 0xFF, 0x02, 0x01, 0x02])
    slot = bytes([len(der)]) + der
    return slot + bytes(SIGNATURE_SLOT_SIZE - len(slot))


def _make_container(images, ivs=None, version=b"9.99-E001.00"):
    if ivs is None:
        ivs = [0, 0, 0, 0, 0]
    version = (version + b" " * 0x3D)[:0x3D]
    storeds = []
    for image, iv in zip(images, ivs):
        clear = lzss_compress(image)
        stored, _ = autokey_encode(clear, iv)
        storeds.append(stored)
    split = max(1, len(images[0]) // 2)
    fields = [
        len(storeds[0]), len(images[0]), split, len(images[0]) - split,
        len(storeds[1]), len(images[1]),
        len(storeds[2]), len(images[2]),
        len(storeds[3]), len(images[3]),
        len(storeds[4]), len(images[4]),
        0x10, 0x10,
    ]
    header = MAGIC + version + struct.pack("<14I", *fields)
    assert len(header) == HEADER_SIZE
    out = bytearray(header)
    for idx, stored in enumerate(storeds):
        out.extend(stored)
        out.extend(_sig_slot(idx + 1))
    out.extend(bytes(POST_R5_PADDING_SIZE))
    out.extend(b"EY")
    out.extend(_sig_slot(9))
    return bytes(out), storeds, images


class PrimitiveTests(unittest.TestCase):
    def test_autokey_matches_formula_and_roundtrips(self):
        rnd_data = bytes(((i * 37 + 11) & 0xFF) for i in range(300))
        for iv in (0x00, 0x05, 0x82, 0x95, 0xFF):
            stored, end = autokey_encode(rnd_data, iv)
            prev = iv
            expected = bytearray()
            for i, p in enumerate(rnd_data):
                expected.append(p ^ ((prev + i + FEEDBACK_CONSTANT) & 0xFF))
                prev = p
            self.assertEqual(stored, bytes(expected))
            plain, end2 = autokey_decode(stored, iv)
            self.assertEqual(plain, rnd_data)
            self.assertEqual(end, end2)
            self.assertEqual(end, rnd_data[-1])

    def test_lzss_overlap_and_roundtrip(self):
        image, used = lzss_decompress(b"\x07ABC\xee\xf3", 9)
        self.assertEqual(image, b"ABCABCABC")
        self.assertEqual(used, 6)
        samples = [
            b"A", b"AB", b"ABC", b"ABCABCABC", b"A" * 64,
            bytes(range(32)) * 8,
            bytes(((i * 73 + 9) & 0xFF) for i in range(3000)),
        ]
        for sample in samples:
            enc = lzss_compress(sample)
            dec, consumed = lzss_decompress(enc, len(sample))
            self.assertEqual(dec, sample)
            self.assertEqual(consumed, len(enc))
        with self.assertRaises(ValueError):
            lzss_decompress(b"\x01", 1)

    def test_iv_recovery_synthetic_including_fallback_flag(self):
        # b"A"*256 compresses with first flag 0x01, exercising search beyond 0xef/0xff.
        for image in (b"VectorTable" * 20, b"A" * 256, bytes(range(256)) * 2):
            clear = lzss_compress(image)
            for chosen_iv in (0x00, 0x47, 0x95):
                stored, _ = autokey_encode(clear, chosen_iv)
                got_image, got_clear, found_iv, _ = decode_stream(stored, len(image))
                self.assertEqual(got_image, image)
                self.assertEqual(got_clear, clear)
                self.assertEqual(found_iv, chosen_iv)
        stored, _ = autokey_encode(lzss_compress(b"hello world" * 30), 0x33)
        with self.assertRaises(ValueError):
            decode_stream(stored[:4], 330)

    def test_signature_slot_parser(self):
        parsed = parse_signature_slot(_sig_slot(7))
        self.assertTrue(parsed["present"])
        self.assertEqual(parsed["integer_lengths"], [1, 1])
        self.assertTrue(parsed["sequence_ok"])
        self.assertTrue(parsed["slot_padding_zero"])
        self.assertEqual(parse_signature_slot(bytes(SIGNATURE_SLOT_SIZE))["present"], False)


class SyntheticContainerTests(unittest.TestCase):
    def _images(self):
        return [
            bytes(range(64)) * 4 + b"R1" * 20,
            b"R2" * 80 + bytes(range(20)),
            b"R3" * 90 + b"abcabcabc",
            bytes(((i * 19) & 0xFF) for i in range(150)),
            b"R5" * 100,
        ]

    def test_parse_and_decode_synthetic(self):
        images = self._images()
        ivs = [0x95, 0x82, 0x99, 0x05, 0x80]
        raw, storeds, _ = _make_container(images, ivs)
        parsed = parse_container(raw)
        self.assertEqual(parsed["version"], "9.99-E00")
        self.assertEqual(parsed["fields"][12:14], [0x10, 0x10])
        self.assertEqual(parsed["r6"]["tag"], "EY")
        pos = HEADER_SIZE
        for idx, name in enumerate(STREAM_NAMES):
            info = parsed["streams"][name]
            self.assertEqual(info["offset"], pos)
            self.assertEqual(info["stored_size"], len(storeds[idx]))
            self.assertEqual(info["decoded_size"], len(images[idx]))
            self.assertTrue(info["signature"]["present"])
            pos += len(storeds[idx]) + SIGNATURE_SLOT_SIZE
        self.assertEqual(parsed["post_r5_padding"]["offset"], pos)
        self.assertEqual(parsed["r6"]["offset"], pos + POST_R5_PADDING_SIZE)
        self.assertEqual(len(raw), pos + POST_R5_PADDING_SIZE + R6_SIZE)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "synthetic.dat"
            source.write_bytes(raw)
            manifest = decode(source, Path(tmp) / "out", verify_roundtrip=False)
            self.assertEqual(manifest["source_size"], len(raw))
            self.assertEqual(len(manifest["streams"]), 5)
            for idx, name in enumerate(STREAM_NAMES):
                disp = {"R1": "console", "R2": "maindsp", "R3": "station", "R4": "rfdsp", "R5": "gps"}.get(name, name)
                self.assertEqual(
                    manifest["streams"][disp]["decoded_sha256"],
                    hashlib.sha256(images[idx]).hexdigest())
                self.assertEqual(manifest["streams"][disp]["initial_feedback"], ivs[idx])

    def test_repack_synthetic_changes_size_and_offsets(self):
        images = self._images()
        raw, storeds, _ = _make_container(images, [1, 2, 3, 4, 5])
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source.dat"
            out = Path(tmp) / "repacked.dat"
            source.write_bytes(raw)
            # New stream is larger/more compressible so stored length changes.
            new_r2 = b"NEW-R2-" * 300 + bytes(range(40))
            result = repack(source, "R2", new_r2, out)
            parsed = parse_container(result)
            self.assertEqual(parsed["fields"][5], len(new_r2))
            self.assertNotEqual(parsed["fields"][4], len(storeds[1]))
            self.assertTrue(verify(out, "R2", new_r2))
            self.assertFalse(verify(out, "R2", images[1]))
            # Untouched streams, their signature slots and R6 stay byte-identical.
            old = parse_container(raw)
            for name in ("R1", "R3", "R4", "R5"):
                oi = old["streams"][name]
                ni = parsed["streams"][name]
                self.assertEqual(
                    raw[oi["offset"]:oi["offset"] + oi["stored_size"]],
                    result[ni["offset"]:ni["offset"] + ni["stored_size"]])
                self.assertEqual(
                    raw[oi["signature_offset"]:oi["signature_offset"] + SIGNATURE_SLOT_SIZE],
                    result[ni["signature_offset"]:ni["signature_offset"] + SIGNATURE_SLOT_SIZE])
            or6 = old["r6"]
            nr6 = parsed["r6"]
            self.assertEqual(
                raw[or6["offset"]:or6["offset"] + R6_SIZE],
                result[nr6["offset"]:nr6["offset"] + R6_SIZE])
            # R1 split fields remain consistent when the R1 image is replaced.
            new_r1 = b"short-r1"
            repack(source, "R1", new_r1, out)
            parsed2 = parse_container(out.read_bytes())
            self.assertEqual(parsed2["fields"][1], len(new_r1))
            self.assertEqual(parsed2["fields"][2] + parsed2["fields"][3], len(new_r1))
            self.assertTrue(verify(out, "R1", new_r1))


class IvDerivationTests(unittest.TestCase):
    """The per-stream autokey IV is derived from the header's version field."""

    @staticmethod
    def _images():
        return [b"R1" * 100, b"R2" * 100, b"R3" * 100, b"R4" * 100, b"R5" * 100]

    def test_derive_stream_iv_matches_known_containers(self):
        self.assertEqual(len(REAL_VERSION_E), 0x3D)
        self.assertEqual(len(REAL_VERSION_J), 0x3D)
        expected_e = {"R1": 0x95, "R2": 0x82, "R3": 0x99, "R4": 0x05, "R5": 0x80}
        expected_j = {"R1": 0x9A, "R2": 0x82, "R3": 0x9E, "R4": 0x05, "R5": 0x80}
        for name in STREAM_NAMES:
            self.assertEqual(derive_stream_iv(REAL_VERSION_E, name), expected_e[name])
            self.assertEqual(derive_stream_iv(REAL_VERSION_J, name), expected_j[name])

    def test_decode_prefers_derived_iv(self):
        ivs = [0x95, 0x82, 0x99, 0x05, 0x80]
        raw, _, _ = _make_container(self._images(), ivs, version=REAL_VERSION_E)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "synthetic.dat"
            source.write_bytes(raw)
            manifest = decode(source, Path(tmp) / "out", verify_roundtrip=False)
            for idx, name in enumerate(STREAM_NAMES):
                disp = {"R1": "console", "R2": "maindsp", "R3": "station", "R4": "rfdsp", "R5": "gps"}.get(name, name)
                entry = manifest["streams"][disp]
                self.assertEqual(entry["initial_feedback"], ivs[idx])
                self.assertEqual(entry["initial_feedback_source"],
                                 "version_subfield_sum")

    def test_decode_falls_back_to_search(self):
        # Default synthetic version "9.99-E001.00" does not sum to the used IVs,
        # so the decoder must recover them by the validated search instead.
        ivs = [0x95, 0x82, 0x99, 0x05, 0x80]
        raw, _, _ = _make_container(self._images(), ivs)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "synthetic.dat"
            source.write_bytes(raw)
            manifest = decode(source, Path(tmp) / "out", verify_roundtrip=False)
            for idx, name in enumerate(STREAM_NAMES):
                disp = {"R1": "console", "R2": "maindsp", "R3": "station", "R4": "rfdsp", "R5": "gps"}.get(name, name)
                entry = manifest["streams"][disp]
                self.assertEqual(entry["initial_feedback"], ivs[idx])
                self.assertEqual(entry["initial_feedback_source"], "search")

    def test_repack_default_iv_is_radio_compatible(self):
        raw, _, _ = _make_container(self._images(), [0, 0, 0, 0, 0],
                                    version=REAL_VERSION_E)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source.dat"
            out = Path(tmp) / "repacked.dat"
            source.write_bytes(raw)
            new_r2 = b"NEW-R2-" * 300 + bytes(range(40))
            repack(source, "R2", new_r2, out)
            # The repacked R2 stream must decode with the version-derived IV
            # (what the radios compute), not with an arbitrary default.
            manifest = decode(out, Path(tmp) / "decoded", verify_roundtrip=False)
            entry = manifest["streams"]["maindsp"]
            self.assertEqual(entry["initial_feedback"], 0x82)
            self.assertEqual(entry["initial_feedback_source"], "version_subfield_sum")
            self.assertEqual(entry["decoded_sha256"],
                             hashlib.sha256(new_r2).hexdigest())


@unittest.skipUnless(E_PATH.exists() and J_PATH.exists(),
                     "needs user-supplied IC-7110 .dat files")
class RealFirmwareTests(unittest.TestCase):
    EXPECTED_FIELDS_E = [
        0x7F0973, 0xFC0000, 0xC00000, 0x3C0000,
        0xFFE70, 0x140000, 0x1428A1, 0x800000,
        0x1DB661, 0x262407, 0xCE465, 0xB7670, 0x10, 0x10,
    ]
    EXPECTED_FIELDS_J = [
        0x7F0725, 0xFC0000, 0xC00000, 0x3C0000,
        0xFFE70, 0x140000, 0x1426BD, 0x800000,
        0x1DB661, 0x262407, 0xCE465, 0xB7670, 0x10, 0x10,
    ]
    EXPECTED_OFFSETS_E = {
        "R1": (0x79, 0x7F09EC),
        "R2": (0x7F0AEC, 0x8F095C),
        "R3": (0x8F0A5C, 0xA332FD),
        "R4": (0xA333FD, 0xC0EA5E),
        "R5": (0xC0EB5E, 0xCDCFC3),
    }
    EXPECTED_OFFSETS_J = {
        "R1": (0x79, 0x7F079E),
        "R2": (0x7F089E, 0x8F070E),
        "R3": (0x8F080E, 0xA32ECB),
        "R4": (0xA32FCB, 0xC0E62C),
        "R5": (0xC0E72C, 0xCDCB91),
    }
    EXPECTED_SHA256_E = {
        "R1": "2cc5c5a1908c55e8111e40e6b3696680cb1fbe3487490776410767770e369928",
        "R2": "b1ff6f1af81579e5b478a4ca4bad8288a693ed17e6ddbc90a991cfbc9455de6e",
        "R3": "c00a6d26542f4cdef8b7ad8d2ec72c063342ca30c72ec5b5cb4ba68de9ef4339",
        "R4": "09927c9fca50972fa772fa4730ab1ce9f9eac4df022edffd0f71dae8b2f19990",
        "R5": "b30ea59f0c4844413c52e65458ffe0c4586d99cd3631d10b66985330fcbe5a51",
    }
    EXPECTED_SHA256_J = {
        "R1": "e46f41bea2e15c444777289a6ec124c9aa9a1c6942b5e947088fc850e828f0a5",
        "R2": "b1ff6f1af81579e5b478a4ca4bad8288a693ed17e6ddbc90a991cfbc9455de6e",
        "R3": "257aed9a7eabdf7e0353af6dbe53ec2c507e39d94498a5a0a260ffac1a402be0",
        "R4": "09927c9fca50972fa772fa4730ab1ce9f9eac4df022edffd0f71dae8b2f19990",
        "R5": "b30ea59f0c4844413c52e65458ffe0c4586d99cd3631d10b66985330fcbe5a51",
    }

    def test_headers_layout_and_shared_variant_segments(self):
        e = E_PATH.read_bytes()
        j = J_PATH.read_bytes()
        self.assertEqual(len(e), 0xCDD2D5)
        self.assertEqual(len(j), 0xCDCEA3)
        self.assertEqual(hashlib.md5(e).hexdigest(), "6cfc3e333dcf36b0fd0b5ce91eafd0c5")
        self.assertEqual(hashlib.md5(j).hexdigest(), "074cce340c7fb0326d71860b607ae589")
        ce = parse_container(e)
        cj = parse_container(j)
        self.assertEqual(ce["version"], "3.11-E00")
        self.assertEqual(cj["version"], "3.11-J00")
        self.assertEqual(ce["fields"], self.EXPECTED_FIELDS_E)
        self.assertEqual(cj["fields"], self.EXPECTED_FIELDS_J)
        self.assertEqual(ce["r6"]["offset"], 0xCDD1D3)
        self.assertEqual(cj["r6"]["offset"], 0xCDCDA1)
        for idx, name in enumerate(STREAM_NAMES):
            start, end = self.EXPECTED_OFFSETS_E[name]
            info = ce["streams"][name]
            self.assertEqual((info["offset"], info["offset"] + info["stored_size"]),
                             (start, end))
            self.assertEqual(info["signature_offset"], end)
            self.assertTrue(info["signature"]["present"])
            self.assertTrue(info["signature"]["sequence_ok"])
            self.assertEqual(len(info["signature"]["integer_lengths"]), 2)
            startj, endj = self.EXPECTED_OFFSETS_J[name]
            infoj = cj["streams"][name]
            self.assertEqual((infoj["offset"], infoj["offset"] + infoj["stored_size"]),
                             (startj, endj))
        for name in ("R2", "R4", "R5"):
            ie, ij = ce["streams"][name], cj["streams"][name]
            self.assertEqual(
                e[ie["offset"]:ie["offset"] + ie["stored_size"]],
                j[ij["offset"]:ij["offset"] + ij["stored_size"]])
            self.assertEqual(
                e[ie["signature_offset"]:ie["signature_offset"] + SIGNATURE_SLOT_SIZE],
                j[ij["signature_offset"]:ij["signature_offset"] + SIGNATURE_SLOT_SIZE])
        for name in ("R1", "R3"):
            ie, ij = ce["streams"][name], cj["streams"][name]
            self.assertNotEqual(
                e[ie["offset"]:ie["offset"] + ie["stored_size"]],
                j[ij["offset"]:ij["offset"] + ij["stored_size"]])

    def test_full_decode_hashes_and_ivs(self):
        expected_ivs_e = {"R1": 0x95, "R2": 0x82, "R3": 0x99, "R4": 0x05, "R5": 0x80}
        expected_ivs_j = {"R1": 0x9A, "R2": 0x82, "R3": 0x9E, "R4": 0x05, "R5": 0x80}
        for path, fields, hashes, ivs in (
            (E_PATH, self.EXPECTED_FIELDS_E, self.EXPECTED_SHA256_E, expected_ivs_e),
            (J_PATH, self.EXPECTED_FIELDS_J, self.EXPECTED_SHA256_J, expected_ivs_j),
        ):
            raw = path.read_bytes()
            c = parse_container(raw)
            for name in STREAM_NAMES:
                info = c["streams"][name]
                stored = raw[info["offset"]:info["offset"] + info["stored_size"]]
                image, clear, iv, _ = decode_stream(
                    stored, info["decoded_size"], verify_roundtrip=False)
                self.assertEqual(len(image), info["decoded_size"])
                self.assertEqual(hashlib.sha256(image).hexdigest(), hashes[name])
                self.assertEqual(iv, ivs[name])
                self.assertEqual(clear[0], 0xEF if name in ("R1", "R3") else 0xFF)

    def test_real_r5_modified_repack_roundtrip(self):
        source = E_PATH
        raw = source.read_bytes()
        c = parse_container(raw)
        info = c["streams"]["R5"]
        stored = raw[info["offset"]:info["offset"] + info["stored_size"]]
        image = bytearray(decode_stream(stored, info["decoded_size"],
                                        verify_roundtrip=False)[0])
        image[100] ^= 0x5A
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r5-mod.dat"
            result = repack(source, "R5", bytes(image), out)
            self.assertTrue(verify(out, "R5", bytes(image)))
            parsed = parse_container(result)
            self.assertEqual(parsed["fields"][11], len(image))
            self.assertEqual(parsed["fields"][10], parsed["streams"]["R5"]["stored_size"])
            # Signatures are carried over verbatim, not regenerated.
            self.assertEqual(
                parsed["streams"]["R5"]["signature"]["der_hex"],
                c["streams"]["R5"]["signature"]["der_hex"])


if __name__ == "__main__":
    unittest.main()
