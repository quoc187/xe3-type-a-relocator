# xe3-type-a-relocator

Clean-room Python 3 (stdlib-only) tools to relocate **FujiMod V2 (v48)** and **V3 Preview (v132)** from **Fujifilm X-E3 Ver. 1.32 Type B (`Payload 2` / `img2`)** to **Type A (`Payload 1` / `img1`)** for **Zero-Flash SD→RAM boot**.

> **BYOB (Bring Your Own Binaries):** This repository contains **zero** proprietary Fujifilm firmware files and **zero** redistributed `ffboot.bin` / `FMPATCH.BIN` binaries. You supply your own official `FWUP0014.DAT` (from Fujifilm) and upstream Type B files (from [`nstarinsky/fuji-xe3-custom`](https://github.com/nstarinsky/fuji-xe3-custom)) and reproduce the bit-identical Type A outputs locally.

---

## Safety Warning (Read First)

- **Zero-Flash SD→RAM ONLY.** Powering off or removing the SD card returns the camera 100% to stock firmware 1.32.
- **Do NOT** run this tool on `NOR autoload from SD/FMPATCH.BIN` (blocked by default) and **do NOT** enable `sd_autostart` in `SETTINGS.JSN`.
- **SD card requirements:** SDHC **≤ 32 GB**, formatted **`FAT32`** with **`MBR`** partition table (the X-Processor Pro Boot ROM cannot boot `exFAT` or `GPT`).
- Never format the SD card inside the camera after copying the mod files. Use at your own risk.

---

## Quick Start (One Command)

Requires **Python 3.10+** (no third-party packages).

1. Download official Fujifilm X-E3 Ver. 1.32 firmware (`FWUP0014.DAT`, SHA-256 `28a7786ee3cd86b44d714daaa19f82e0d61710798cffd0fa142c1a960a67830d`).
2. Download upstream Type B `ffsys.bin`, `ffboot.bin`, and `FMPATCH.BIN` (`V2 UPDATE` or `V3 PREVIEW`) plus `FUJIMOD/` from [`nstarinsky/fuji-xe3-custom`](https://github.com/nstarinsky/fuji-xe3-custom).
3. Run:

```bash
python3 build_type_a.py \
  --dat /path/to/FWUP0014.DAT \
  --ffboot /path/to/ffboot.bin \
  --fmpatch /path/to/FMPATCH.BIN \
  --out build/type-a
```

4. Copy to the root of your FAT32/MBR SDHC card:
   - `ffsys.bin` *(unchanged from upstream — IPL/DRAM init is identical on Type A & Type B)*
   - `build/type-a/ffboot.bin`
   - `build/type-a/FMPATCH.BIN`
   - `FUJIMOD/` folder *(from upstream)*
5. Boot on X-E3 Type A: Camera OFF → hold **`Fn1`** + **press Rear Command Dial** → switch power **ON**.

---

## Expected Output Checksums

Improved branch outputs (current `build_type_a.py`; deterministic). **V2 improved is hardware-verified on a physical Fujifilm X-E3 1.32 Type A (Zero-Flash SD→RAM).** V3 improved remains pending on-camera verification:

| File (Type A) | Size | CRC32 (`body[0x80:]`) | SHA-256 |
|---|---:|---|---|
| `FMPATCH.BIN` — **V2 (v48) Type A improved** | `877,716` B | `0x2bd7c00a` | `ec96553208b59594ac247bde6695258fa4ef6ee1f8b9c1aea24d9a5ee3a137a8` |
| `FMPATCH.BIN` — **V3 (v132) Type A improved** | `1,024,976` B | `0xeeb54248` | `d3346c590ad657c60bfd929eb402ab2192e3917a24e6bddb5cb9c283e34ab157` |

Upstream baseline outputs (commit `6598e18`, hardware-verified as reported in upstream README):

| File (Type A) | Size | CRC32 (`body[0x80:]`) | SHA-256 |
|---|---:|---|---|
| `ffboot.bin` (Type A, 12-word relocated) | `71,680` B | — | `506a60bb3b6f49720643892403d9c29e210c7c3b5689cc9aa1985fc8a8ad3aa1` |
| `FMPATCH.BIN` — **V2 (v48) Type A baseline** | `877,716` B | `0x558d3494` | `77d1a5764be4f882f511ae224b4318751ba87457ee52254d7c8818ff170fc054` |
| `FMPATCH.BIN` — **V3 (v132) Type A baseline** | `1,024,976` B | `0xa3ddf0d8` | `2155b08474631beb49f9e5546e4973368722deaa633cc2f33a6af64f920892fb` |

The improved outputs differ from the baseline by exactly 17 words (CRC + 2 FMBR patch-site addresses + 14 descriptor pointer cells).

---

## Step-by-Step Pipeline (Manual)

If you prefer inspecting intermediate outputs directly:

```bash
# 1. Unpack dual-container FWUP0014.DAT -> img1.bin (Type A) & img2.bin (Type B)
python3 tools/ffp_dat.py unpack /path/to/FWUP0014.DAT --out data/unpacked

# 2. Extract all 7 Master Partition Table RAM slices for both images
python3 tools/ffp_lz.py data/unpacked/FWUP0014.img1.bin --ram-slices --out data/slices_a
python3 tools/ffp_lz.py data/unpacked/FWUP0014.img2.bin --ram-slices --out data/slices_b

# 3. Relocate 12 uint32 words in ffboot.bin
python3 tools/patch_ffboot_type_a.py --src /path/to/ffboot.bin --out build/type-a/ffboot.bin

# 4. Relocate FMPATCH.BIN (V2 or V3) and emit JSON verification report
python3 tools/relocate_fmpatch_type_a.py \
  --input /path/to/FMPATCH.BIN \
  --type-b-slices data/slices_b \
  --type-a-slices data/slices_a \
  --output build/type-a/FMPATCH.BIN \
  --report build/type-a/relocation_report.json
```

---

## Technical Summary (Type B → Type A)

### 7-Section RAM Layout Shifts (`FWUP0014.DAT` v1.32)

Extracted from the Master Partition Table (`0x00120100` / `0x00120220`, `+0x54` image header):

| Section | Type B Base | Type A Base | Shift (Type A − Type B) |
|---|---|---|---|
| `sec1_kernel` | `0x00b51000` | `0x00b51000` | `0x0` mostly; `-0xe0` at Hook 2 (`0x00d028e0` → `0x00d02800`) |
| `sec1_bss` | `0x00ff2000` | `0x00ff2000` | `0x0` |
| `sec2_main` | `0x01417000` | `0x01417000` | Non-uniform (`-0x6330..-0x6484`), resolved via opcode-masked matching |
| `sec2_bss` | `0x01b05000` | `0x01aff000` | `-0x6000` (`< 0x01b80000`) / `-0x6080` (`>= 0x01b80000`) |
| `sec5_osd` | `0x023d9000` | `0x024e2000` | Uniform `+0x109000` |
| `sec6_aux` | `0x02995000` | `0x02a9e000` | Uniform `+0x109000` |
| `sec7_wifi` | `0x0299c000` (`3.22 MiB`) | `0x02aa5000` (`2.32 MiB`) | Wi-Fi/socket code shifts monotonically in `+0xe1494..+0xe1688` |

### Key ARM32 Relocation Pitfalls Handled

1. **Wide-gap `MOVW`/`MOVT` pairs (`-mlong-calls`):** Overlay/menu code separates `MOVW` and `MOVT` by up to 11 instructions (`MOVWT_MAX_GAP_INSNS = 32`), avoiding 6 missed `sec5_osd` references.
2. **Register clobber & opposite-condition guards:** Tracks `Rd` overwrites and skips opposite ARM32 condition codes (`cond2 == cond1 ^ 1`, e.g. `MOVWNE`/`MOVWEQ`/`MOVTNE`) so `osd_image` (`0x02d3f458`) does not double-shift `0x02697cc8`.
3. **Mixed large `.rodata`/asset segments (`> 64 KiB`):** Avoids corrupting packed `2×uint16` coordinates; relocates the 3 `sec5_osd` pointers anchored by the `"XpxT"` (`0x54787058`) struct header, plus aligned firmware pointers in sentinel-terminated descriptor structs (`[..., 0, ptr, 0xfffffffe, ...]`). The sentinel rule adds 14 missing OSD/UI/Wi-Fi pointer relocations in V2 rec45 and V3 rec55.
4. **Duplicate thunk blocks / ambiguous opcode matches:** When the 10+10 opcode-masked context matches several identical thunk blocks, rescues with wider windows (20+20, 30+30, 40+40) before the nearest-offset fallback. This corrects FMBR patch records 213/214 in V2 and V3 from `0x1806944`/`0x1806948` to the matching Type A thunks `0x1803fdc`/`0x1803fe0`.

---

## Hardware Verification Status

- **Verified on physical Fujifilm X-E3 1.32 Type A (Zero-Flash SD→RAM) — baseline `6598e18` outputs only:**
  - Both V2 (v48) and V3 (v132) Type A boot cleanly, generate `SETTINGS.JSN`, display FujiMod menus, and open/operate the graphical **`TONE CURVE`** screen without freezing.
  - Power-off or SD card removal cleanly restores stock firmware 1.32.
- **Improved outputs on this branch (`type-a-extra-fixes`):** differ from the verified baseline only in the 2 patch-site addresses and 14 sentinel pointer cells described above.
  - **V2 improved (`ec965532…`): verified booting on a physical Fujifilm X-E3 1.32 Type A (Zero-Flash SD→RAM) in a hardware test.**
  - **V3 improved (`d3346c59…`): pending on-camera verification.**
- **Untested / community testing welcome:**
  - Not all 39 individual V3 mods (e.g., full Wi-Fi/LAN Gallery flows or extended burst/CH-CL edge cases) have been exhaustively stress-tested on hardware yet.

## License

MIT License — see [`LICENSE`](LICENSE).
