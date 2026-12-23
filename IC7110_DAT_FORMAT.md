# IC-7110 DAT — container, autokey and LZSS

Format and codec for the Icom **IC-7110** firmware `.dat` container, recovered and
round-trip-verified on `7110E102.dat` (E, firmware 3.11) and `7110J102.dat` (J,
firmware 3.11). The IC-7110 uses a different container and obfuscation from the
IC-705 / IC-9700 / IC-905 RZ/A1 family; see [`IC705_DAT_FORMAT.md`](IC705_DAT_FORMAT.md)
for that family.

```sh
python3 ic7110_decode.py 7110E102.dat decoded/7110E102
python3 ic7110_repack.py 7110E102.dat gps decoded/7110E102/gps.bin modified.dat
```

The decoder writes raw decoded images `console.bin`, `maindsp.bin`, `station.bin`,
`rfdsp.bin`, `gps.bin` (see [Output files and naming](#output-files-and-naming)),
the post-autokey `*.clear.bin` streams, and `manifest.json` (header fields,
offsets, IVs, hashes, signature metadata and embedded-font metadata). Existing
unchanged files are reused; changed files are never silently overwritten.

## Header (0x79 bytes)

| Offset | Size | Role |
|---:|---:|---|
| `0x00` | 4 | Magic `44 55 55 99` (`DUU\x99`) |
| `0x04` | 0x3d | ASCII version field (`0x04..0x40` inclusive) |
| `0x41` | 0x38 | Fourteen little-endian u32 fields (`0x41..0x78`) |

There is **no separate sub-header**: the first stream begins at `0x79`, immediately
after the header fields.

The 61-byte ASCII version field starts with an 8-character variant/version code and
continues with a compound version:

```text
E: 3.11-E001.00-0002.022.002.70-E002.103.022.002.0120158    0.00
J: 3.11-J001.00-0002.022.002.70-J002.103.022.002.0120158    0.00
```

Header fields (`f0`..`f13`):

| Field | Offset | Interpretation | E | J |
|---|---:|---|---:|---:|
| `f0` | `0x41` | R1 stored size | `0x7f0973` | `0x7f0725` |
| `f1` | `0x45` | R1 decoded size | `0xfc0000` | `0xfc0000` |
| `f2` | `0x49` | R1 split offset (upper/font region) | `0xc00000` | `0xc00000` |
| `f3` | `0x4d` | R1 split size (`f1 = f2 + f3`) | `0x3c0000` | `0x3c0000` |
| `f4` | `0x51` | R2 stored size | `0xffe70` | `0xffe70` |
| `f5` | `0x55` | R2 decoded size | `0x140000` | `0x140000` |
| `f6` | `0x59` | R3 stored size | `0x1428a1` | `0x1426bd` |
| `f7` | `0x5d` | R3 decoded size | `0x800000` | `0x800000` |
| `f8` | `0x61` | R4 stored size | `0x1db661` | `0x1db661` |
| `f9` | `0x65` | R4 decoded size | `0x262407` | `0x262407` |
| `f10` | `0x69` | R5 stored size | `0xce465` | `0xce465` |
| `f11` | `0x6d` | R5 decoded size | `0xb7670` | `0xb7670` |
| `f12` | `0x71` | Unknown, constant | `0x10` | `0x10` |
| `f13` | `0x75` | Unknown, constant | `0x10` | `0x10` |

`f2`/`f3` exactly describe the upper `0x3c0000` bytes of decoded R1: that region
starts at `0xc00000` and holds two length-prefixed TrueType fonts. Any further
meaning of the split fields, and the meaning of `f12`/`f13`, are not proven.

## Container layout

Five payloads (`R1`..`R5`) appear in header order. Each payload is followed by one
`0x100`-byte **signature slot**. After R5's slot are `0x110` zero bytes and a final
`0x102`-byte block (`R6`): the ASCII tag `EY` followed by another `0x100`-byte
signature slot. R6 ends exactly at EOF; it is not an LZSS-compressed stream.

There are no other inter-stream separators: the zero-looking space between a payload
and the next one is the tail padding of the preceding signature slot.

| Stream | E payload | E signature slot | J payload | J signature slot |
|---|---|---|---|---|
| R1 | `0x000079..0x7f09ec` | `0x7f09ec..0x7f0aec` | `0x000079..0x7f079e` | `0x7f079e..0x7f089e` |
| R2 | `0x7f0aec..0x8f095c` | `0x8f095c..0x8f0a5c` | `0x7f089e..0x8f070e` | `0x8f070e..0x8f080e` |
| R3 | `0x8f0a5c..0xa332fd` | `0xa332fd..0xa333fd` | `0x8f080e..0xa32ecb` | `0xa32ecb..0xa32fcb` |
| R4 | `0xa333fd..0xc0ea5e` | `0xc0ea5e..0xc0eb5e` | `0xa32fcb..0xc0e62c` | `0xc0e62c..0xc0e72c` |
| R5 | `0xc0eb5e..0xcdcfc3` | `0xcdcfc3..0xcdd0c3` | `0xc0e72c..0xcdcb91` | `0xcdcb91..0xcdcc91` |
| Pad | `0xcdd0c3..0xcdd1d3` (`0x110` zeros) | | `0xcdcc91..0xcdcda1` (`0x110` zeros) | |
| R6 | tag at `0xcdd1d3`, slot `0xcdd1d5..0xcdd2d5` | | tag at `0xcdcda1`, slot `0xcdcda3..0xcdcea3` | |

Total sizes: E `0xcdd2d5` (13,488,853 bytes), J `0xcdcea3` (13,487,779 bytes).

### Signature slots

A non-empty slot starts with one byte giving the DER length (0x66..0x68, i.e.
102..104 in these files), followed by a DER `SEQUENCE` containing two positive
`INTEGER` values of 48 or 49 bytes each, then zero padding to `0x100` bytes.

The slots are **verified ECDSA secp384r1 (P-384) signatures over SHA-384**
(verified cryptographically against the public key embedded in the radio
firmware):

| slot | signed data |
|---|---|
| R1..R5 | SHA-384 over that stream's **stored** (obfuscated + compressed) bytes |
| R6 (`EY`) | SHA-384 over the whole file except the final slot, `[0, size-0x100)` (including the `EY` tag) |

The public key is a single Icom key (ASCII-hex uncompressed point
`040356CEC5CE3896…E8DA5BA1`), embedded byte-identically in the console firmware
(`0x2035130a` E / `0x20351192` J) and the station firmware (`0x200803b4` E /
`0x200801f4` J). All five stream slots of **both** `7110E102.dat` and
`7110J102.dat`, and both whole-file signatures, verify with it. The radios
enforce these signatures during an update (the console verifies the whole-file
signature plus the R1/R2/R5 per-stream slots; the station verifies the R3/R4
slots it receives), so a modified container cannot pass without Icom's private
key.

The R2, R4 and R5 slots are byte-identical between E and J (consistent with their
payloads being identical). The R1, R3 and R6 slots differ. `ic7110_decode.py` parses
and records the slots; `ic7110_repack.py` preserves them verbatim.

## Codec

Every payload R1..R5 undergoes two reversible stages.

### 1. Per-stream plaintext-feedback autokey

The counter is **stream-relative** (`i = 0` at the payload start), the feedback is
the previous *plaintext* byte, and the constant is `0x3b`:

```text
plain[i]  = stored[i] XOR ((prev_plain + i + 0x3b) & 0xff)
stored[i] = plain[i]  XOR ((prev_plain + i + 0x3b) & 0xff)
```

`prev_plain` is initialized to a per-stream IV that is **not stored** — it is
derived from the header's ASCII version field. Each stream's IV is the sum,
mod 256, of its version-subfield bytes (this is exactly what the radios compute
at update time, confirmed in both units' updater code):

| Stream | Version-subfield slice (of the 61-byte version field) | Example (E) | E IV | J IV |
|---|---|---|---:|---:|
| R1 | `[0:8]` — console app, `3.11-E00` / `3.11-J00` | `sum("3.11-E00")` | `0x95` | `0x9a` |
| R2 | `[16:24]` — MAIN DSP, `2.022.00` | `sum("2.022.00")` | `0x82` | `0x82` |
| R3 | `[24:32]` — station app, `2.70-E00` / `2.70-J00` | `sum("2.70-E00")` | `0x99` | `0x9e` |
| R4 | `[32:48]` — RF DSP, `2.103.02` + `2.002.01` | `sum("2.103.022.002.01")` | `0x05` | `0x05` |
| R5 | `[48:57]` — GPS, `20158    ` (5 digits + 4 spaces) | `sum("20158    ")` | `0x80` | `0x80` |

(Slice `[8:16]` = `1.00-000`, the boot/config component, has no stream; `[57:61]`
is the trailing `0.00`.) This also explains why R1/R3 IVs differ between E and J
(`-E00` vs `-J00` sums) while the identical-content streams R2/R4/R5 share IVs.

`ic7110_decode.derive_stream_iv` computes the IV this way. For robustness the
decoder **validates** the derived IV (exact decoded size + the LZSS parse
consuming the entire stored payload) and falls back to a search if a container
does not follow the scheme: the first plaintext byte of each stream is an LZSS
flag byte (`0xef` for R1/R3, `0xff` for R2/R4/R5), so a candidate first plaintext
byte `p0` gives `iv = ((stored[0] XOR p0) - 0x3b) & 0xff`, and each candidate is
accepted only by the same exact-parse validation.

### 2. Okumura LZSS

- 4096-byte **zero-initialized** ring, initial cursor `0xfee`.
- Flag bytes **LSB-first**: bit `1` = literal byte, bit `0` = two-byte match.
- Match length `(hi & 0x0f) + 3`.
- Match index `lo | ((hi & 0xf0) << 4)`.
- Terminated by the explicit output length from the header, not an end marker.

Because the ring starts zeroed, early matches can legitimately refer to ring slots
that have not been written yet (real R2 contains such a match at output length 25).
A decoder/validator must not reject a match merely because its distance exceeds the
number of bytes produced so far. In both E and J, all five streams consume their
entire stored length exactly. The separate `ic705_codec.decompress_stream`
implementation produces byte-identical output for every stream; initial-ring reads
occur only very early (R1 at `0x48`, R2 around `0x19..0x54a`, R3 at `0x48`/`0x34c`),
not in the string/resource areas that contain embedded control bytes.

## Boot flow and the decompressed application

The R1/R3 images are **not** executed in place from flash; only the vector/startup
(`0x000000..`) and a small boot stub (`0x004000..`) are stored uncompressed.  The bulk of
the firmware is a **nested Okumura-compressed blob**.  The boot sequence (verified against
the decoded R1) is:

1. **Reset** at flash `0x18000000` (the image's offset 0; the memory controller aliases
   it onto the ARM exception-vector space).
2. **CP15/MMU-disable + hardware init.**
3. **memcpy** the boot stub `0x18004000` → **`0x20004000`** (RAM, `0x8c8` bytes).
4. In the RAM stub: cache/TLB/MMU page-table setup, then a **source-selection** step and
   the **decompression**.
5. **Enable MMU and jump** to the decompressed application at **`0x20005000`**.

### Decompressor and blob location

- The decompressor is the Okumura LZSS routine at **`0x44dc`** (4096-byte stack ring,
  cursor `0xFEE`, `idx = lo | ((hi & 0xf0) << 4)`, `len = (hi & 0x0f) + 3`).
- It is driven from **`0x45f4`**, which runs a 16-byte `memcmp` of the `SX4559 V0.10-000`
  signature to pick the source, then decompresses with `dest`, `src`, `len` arguments.
- **Source selection (internal primary/backup):** *within R1's own image* (unrelated to
  the console/station device split), the stub chooses between two hardcoded candidate
  sources in its literal pool: `0x18010000` (primary/active application) and `0x18600000`
  (backup/golden application at image offset `0x600000`).  The `memcmp` reads the backup
  slot's signature block at `0xbf0000`; if that slot has a valid `SX4559` signature the
  backup is used, otherwise the primary.  Here `0xbf0000` and `0x600000` are both `0xff`
  (erased), so the **primary** source `0x18010000` is used.
- **Length** is read from the blob header at `src+4` (`ldr r2, [r1, #4]`), then `src` is
  advanced by 8 (`add r1, r1, #8`) so the Okumura stream begins at `src+8`.
- **Destination** is a hardcoded literal, `word@0x4800` = **`0x20005000`** (RAM).

### Application blob header (at image offset `0x10000`)

| field | offset | R1 value | R3 value |
|---|---|---|---|
| magic | `src+0` | `0x00244284` | `0x0005067c` |
| declared decompressed length | `src+4` | `0x003ecb70` (~3.9 MB) | `0x0008445c` (~529 KB) |
| compressed data | `src+8` | Okumura stream | Okumura stream |

The decompressed application is a **complete ARM boot image**: vector table
`ldr pc,[pc,#0x18]` ×8, a jump table of RAM handlers (`0x20005060` = reset handler doing
CP15/MMU-disable then FIQ/ABT/IRQ stack setup via `msr cpsr_c,#0xdb/#0xd7/#0xd1`), the
application code and the bulk of the human-readable strings (the reason the outer decoded
image shows few strings).  R3's reset handler and destination literal (`word@0x4800 =
0x20005000`) confirm it targets the same address.

### Memory map (verified from firmware literals)

| Address | Content |
|---|---|
| `0x18000000` | flash base: firmware image (offset 0) — vector table + startup code |
| `0x18004000` | boot stub (uncompressed) |
| `0x18010008` | compressed application blob (nested Okumura) |
| `0x20004000` | boot stub, copied from flash |
| `0x20004840` | stub main entry |
| `0x20005000` | **decompressed application** (boot image: vectors, jump table, app) |
| `0x2080c000` | initial stack pointer |

### Console and station (separate device firmware images)

R1 and R3 are firmware images for **two different hardware units**, each decompressed to
RAM `0x20005000` in its own device — they are **not** A/B variants of a single application:

| Stream | Output name | Blob magic | Decompressed size | Notes |
|---|---|---|---|---|
| R1 | **console** | `0x00244284` | `0x003ecb70` | console unit's application image |
| R3 | **station** | `0x0005067c` | `0x0008445c` | station unit's application image; rest of the image is `0xff` |

Their jump-table handler addresses differ (`R1: 0x20005060, 0x200050e4, 0x200056f8, …`;
`R3: 0x20005060, 0x200050dc, 0x200056b0, …`), so they are different builds of the
application, not byte-identical copies.

## Decoded streams

| Stream | Decoded size | Content / notes | E vs J |
|---|---:|---|---|
| R1 | `0xfc0000` | ARM vectors/startup, boot stub, application, shared data, embedded fonts | **variant** |
| R2 | `0x140000` | Starts ASCII `TIPAcYSX`; mixed low-entropy/padded and high-entropy regions | identical |
| R3 | `0x800000` | ARM vectors/startup, boot stub, second application image; rest `0xff` | **variant** |
| R4 | `0x262407` | Mixed resource image; its `0x80000..0x180000` slice equals R2's `0x40000..0x140000` slice (1 MiB) | identical |
| R5 | `0xb7670` | Near-uniform high-entropy image, starts `00 01 00 00 ...` | identical |

Decoded SHA-256:

| Stream | E | J |
|---|---|---|
| R1 | `2cc5c5a1908c55e8111e40e6b3696680cb1fbe3487490776410767770e369928` | `e46f41bea2e15c444777289a6ec124c9aa9a1c6942b5e947088fc850e828f0a5` |
| R2 | `b1ff6f1af81579e5b478a4ca4bad8288a693ed17e6ddbc90a991cfbc9455de6e` | same |
| R3 | `c00a6d26542f4cdef8b7ad8d2ec72c063342ca30c72ec5b5cb4ba68de9ef4339` | `257aed9a7eabdf7e0353af6dbe53ec2c507e39d94498a5a0a260ffac1a402be0` |
| R4 | `09927c9fca50972fa772fa4730ab1ce9f9eac4df022edffd0f71dae8b2f19990` | same |
| R5 | `b30ea59f0c4844413c52e65458ffe0c4586d99cd3631d10b66985330fcbe5a51` | same |

### R1 structure

- `0x000000..0x000263`: ARM vector/startup code (starts `18 f0 9f e5` ×4; the
  standard ARM `ldr pc, [pc, #0x18]` vector pattern).
- `0x004000..0x0048c8`: shared boot stub, byte-identical E/J.
- `0x004f00`: string `SX4559 V0.10-000`.
- Variant application region `[0x10000, 0x37ecf3)` (E) / `[0x10000, 0x37ebc3)`
  (J). Both share the prefix up to `0x10000` and the suffix from `0x37ecf3`;
  3,567,044 bytes differ in the E/J active region.  **This is the nested Okumura
  blob at `0x10008` (header `0x00244284` + length `0x003ecb70`) decompressed to RAM
  `0x20005000` — see *Boot flow and the decompressed application* above.**
- `0x5e0000..0x5e3507` and `0x5f0000..0x5f2a94`: shared data ranges, byte-identical
  E/J.
- `0xc00000..0xfc0000`: header-declared R1 split region:
  - `0xc00000`: LE32 length `0x3a2584`, followed by a TrueType font
    (`ICOMp_UD_Medium_JP`).
  - `0xfa2588`: LE32 length `0x6424`, followed by a TrueType font
    (`SUDGoDspIWA-HW-Md` / `IWA-UDゴシック表示M`).
  - `0xfa89b0..0xfbffef`: `0xff` padding.
  - `0xfbfff0..0xfbffff`: 16-byte version string `SX4559 V1.00-000`.
  - Both fonts are byte-identical between E and J.

### Text/string visibility

Plain `strings` output is misleading for these images. R1 contains many incidental
ASCII runs produced by code/data, while human-readable text is sparse and is not all
stored as contiguous ASCII. There are clean model/version strings (`IC-7110`,
`SX4559 V0.10-000`, `SX4559 V3.11-E00`/`V3.11-J00`, `SX4559 V1.00-000`) and
path-like resource strings (`C:\IC-7110\Csv\RptList`, `C:\IC-7110\Decode\Rtty`,
`\PICTURE\Private\Tx/Rx Hist NNN.dat`), but some records contain control bytes and
Japanese UI text uses Shift-JIS/custom encodings (examples found: `設定`, `周波数`,
`送信`, `受信`, `電源`, `英語`, `メモリー`, `All Memories`, `グループなし`). The
embedded IWA fonts are part of the text-rendering path, so visible text should not
be expected to appear as a dense ASCII string table. R2/R4/R5 are resource/data
images, not code images, and are not expected to contain many meaningful strings.

Some R1 regions additionally contain **nested Okumura/LZSS-style compressed string
or resource blocks**: a flag byte `0xff` followed by eight literal bytes, with
`0xef`/`0xdf`/`0xfb`-style masks where some tokens are matches. Dropping the
all-literal flag bytes reveals strings such as `AES note: built-in imple...`,
`A-%d test #%d: Buffer allocation failed`, `_VERIFY_REQUIRED (defaul...)`,
`I_ALLOW_WEAK_CERTIFICATE`, and path fragments. Parsing those regions as LZSS
tokens and collecting only literal tokens yields coherent text (`AES note:
built-in implementation`, `SHA-%d test #%d: Buffer allocation failed`, and the
path table `C:\IC-7110\Csv\RptList`, `YourMemory`, `Gps...`, `MemoryCh`,
`ScanEdge`, matching the IC-705 layout with `IC-705`→`IC-7110`). This confirms
localized inner compression in string/resource blocks. These flag bytes are
original payload bytes (literal tokens in the outer stream), not decompresser
artifacts; the inner compressed streams still need their boundaries/headers,
initial cursor/history and code references mapped before a clean second-pass
decode.

### R3 structure

- `0x000000..0x000403`: ARM vector/startup code, including
  `Fup_ManuEnd_4559` at `0x33c`.
- `0x004000..0x0048c8`: shared boot stub, byte-identical E/J.
- `0x004f00..0x004f24`: version region (`SX4559 V0.10-000` etc.).
- Variant application region `[0x10000, 0x60683)` (E) / `[0x10000, 0x60519)` (J),
  with 324,957 bytes differing; both share the prefix up to `0x10000` and the suffix
  from `0x60683`. The rest of the `0x800000` image is `0xff` padding.  **This is the
  nested Okumura blob at `0x10008` (header `0x0005067c` + length `0x0008445c`)
  decompressed to RAM `0x20005000` — the station unit's application image.**

## Repacking

`ic7110_repack.py` inverts the codec for one replaced stream: Okumura compression
(reusing `ic_rza1_repack.lzss_compress`), autokey encoding, header stored/decoded
size updates, and rebuilding the exact five-payload / signature-slot / `0x110`-zero
/ R6 layout. The autokey IV defaults to the value derived from the header's version
field (what the radios compute at update time; `--initial-feedback` overrides it —
any other IV still decodes with the search-based decoder but is not what a radio
would compute). For R1 it keeps the split invariant `f1 = f2 + f3` (preserving
`0xc00000` when the new image is large enough, or allowing `--r1-split`).
Untouched payloads, all signature slots, the `0x110` padding and R6 are copied
verbatim.

A repacked container decodes and round-trips structurally, but its signature slots
still carry the original signatures and cannot be regenerated without Icom's
private key. The radios verify the signatures at update time, so a modified
container would be rejected.

## ELF export

For decompiler analysis (Ghidra/IDA), `ic7110_decode.py` also emits a 32-bit ARM
executable ELF for each **boot image** (R1 and R3; R2/R4/R5 are resource/data images
and get no ELF).  `synthesize_stream_elf` locates the blob header at image offset
`0x10000`, reads the declared decompressed length at `+4`, Okumura-decompresses the
blob at `+8`, and emits an ELF with entry point `0x18000000` and three RX
(read + execute, **not** writable) sections:

| Section | Load address | Content |
|---|---|---|
| `FLASH` | `0x18000000` | the full decoded firmware image of that stream |
| `BOOT` | `0x20004000` | `image[0x4000:0x5000]` (the boot stub) |
| `.text` | `0x20005000` | the decompressed application |

This mirrors the IC-705 decoder's ELFs (entry `0x18000000`, `EM_ARM`, `PF_R|PF_X`
program headers, `SHF_ALLOC|SHF_EXECINSTR` sections, no `PF_W`/`SHF_WRITE`).  A
warning is printed to stderr when the blob magic is not one of the known Icom magics
(`0x00244284`, `0x0005067c`).

## Output files and naming

Decoded output uses friendly names for what each stream actually is (matching the
IC-705 style):

| Stream | Meaning | Files |
|---|---|---|
| R1 | console unit MAIN CPU | `console.bin`, `console.clear.bin`, `console.elf` |
| R2 | console MAIN DSP | `maindsp.bin`, `maindsp.clear.bin` |
| R3 | station unit (RF CPU) | `station.bin`, `station.clear.bin`, `station.elf` |
| R4 | station RF DSP / RF FPGA | `rfdsp.bin`, `rfdsp.clear.bin` |
| R5 | GPS | `gps.bin`, `gps.clear.bin` |

plus `manifest.json` (stream keys `console`, `maindsp`, `station`, `rfdsp`, `gps`).
`ic7110_repack.py` accepts either the `Rn` name or the friendly name for the
stream to replace.
