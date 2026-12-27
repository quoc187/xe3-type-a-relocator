#!/usr/bin/env python3
"""
Fujifilm Project (FFP) — X-E3 v1.32 FMPATCH.BIN Relocator (Type B -> Type A).

Relocates a verified X-E3 v1.32 Type B FMPATCH.BIN (FMBPATCH + FMBR 3-table format)
to X-E3 v1.32 Type A using extracted Type A and Type B RAM slices:
  1. Relocates the 3 FMBR table triggers (including Hook 2: 0x00d028e0 -> 0x00d02800).
  2. Relocates all FMBR patch sites (e.g. 286 in V2), verifies preimage compatibility
     against Type A RAM slices, updates old_bytes where firmware-internal branches/pointers
     shifted, and re-encodes ARM32 B/BL or firmware pointers in new_bytes.
  3. Relocates all firmware references inside payload seg[0] (.text):
     - LDR Rd, [PC, #imm] literal pools
     - MOVW + MOVT immediate pairs
     - Direct ARM32 B/BL instructions into firmware
  4. Checks & relocates firmware pointer tables in data segments.
  5. Recomputes IEEE CRC32 over body[0x80:] and emits a strict JSON verification report.

Zero-Flash Safety: Operates strictly on host files; refuses to write outside
build/, data/, .local/, or system temp directories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any

# Reuse ARM32 opcode-relocation mask from sibling tool
sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbol_matcher as sm  # noqa: E402

# --- CONFIG / CONSTANTS -------------------------------------------------------
CONFIG: dict[str, Any] = {
    "FMBPATCH_MAGIC": b"FMBPATCH",
    "FMBR_MAGIC": b"FMBR",
    "HEADER_SIZE": 0x80,
    "SEG_ENTRY_BYTES": 20,
    "SEG_FLAG_PROGBITS": 0x5,
    "FMBR_TABLE_DESC_BYTES": 12,
    "FMBR_PATCH_ENTRY_BYTES": 20,
    "REQUIRED_TABLE_COUNT": 3,
    # Type B X-E3 v1.32 RAM address ranges
    "SEC1_CODE_RANGE": (0x00B51000, 0x00FF2000),
    "SEC1_BSS_RANGE": (0x00FF2000, 0x01417000),
    "SEC2_CODE_RANGE": (0x01417000, 0x01B05000),
    "SEC2_BSS_RANGE": (0x01B05000, 0x023D9000),
    "SEC5_OSD_RANGE": (0x023D9000, 0x02995000),
    "SEC6_AUX_RANGE": (0x02995000, 0x0299C000),
    "SEC7_WIFI_RANGE": (0x0299C000, 0x02CB0000),
    "PAYLOAD_RAM_MIN": 0x02CF0000,
    # Verified uniform delta for sec5_osd and sec6_aux (Type A - Type B)
    "PLAIN_OSD_AUX_DELTA": 0x00109000,
    # Verified piecewise sec2_bss shift (Type A - Type B), cross-checked via sec5_osd oracle
    "SEC2_BSS_SPLIT_ADDR": 0x01B80000,
    "SEC2_BSS_DELTA_LOW": -0x6000,
    "SEC2_BSS_DELTA_HIGH": -0x6080,
    # Search radii for opcode-masked relocation matching
    "SEC1_SEARCH_RADIUS": 0x10000,
    "SEC2_SEARCH_LOW": -0x10000,
    "SEC2_SEARCH_HIGH": 0x4000,
    "SEC2_PREFERRED_BAND": (-0x6800, -0x6200),
    # sec7_wifi differs in size between Type B (3.22 MiB) and Type A (2.32 MiB);
    # Wi-Fi code shifts monotonically in +0xe1494..+0xe1688 (slice offset delta -0x27b6c..-0x27978)
    "SEC7_SEARCH_LOW": -0x40000,
    "SEC7_SEARCH_HIGH": -0x10000,
    "SEC7_PREFERRED_BAND": (0x000E0000, 0x000E3000),
    # GCC -mlong-calls separates MOVW/MOVT up to ~11 insns in FujiMod overlay/menu code
    "MOVWT_MAX_GAP_INSNS": 32,
    # Stage D threshold separating small pointer tables from mixed .rodata/asset segments
    "LARGE_SEG_THRESHOLD_BYTES": 65536,
    # Verified "XpxT" struct header in mixed large segments whose +3/+4/+5 words are sec5_osd pointers
    "XPXT_STRUCT_MAGIC": 0x54787058,
    "XPXT_OSD_PTR_WORD_OFFSETS": (3, 4, 5),
    # Sentinel word bounding descriptor structs in mixed large segments: [..., 0, ptr, 0xfffffffe, ...]
    "LARGE_SEG_SENTINEL_WORD": 0xFFFFFFFE,
    # Wider opcode-masked windows tried when the 10+10 context is ambiguous (e.g. duplicate thunk blocks)
    "WIDE_MOVWT_WINDOWS": ((20, 20), (30, 30), (40, 40)),
    # Known non-pointer numeric constants in BSS range (e.g. FNV-1a prime, byte splat)
    "NON_POINTER_CONSTANTS": {0x00FFF893, 0x01000193, 0x01010101},
}
# ------------------------------------------------------------------------------


def find_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _is_safe_output_path(out_path: Path, repo_root: Path) -> bool:
    resolved = out_path.resolve()
    allowed_roots = (
        (repo_root / "build").resolve(),
        (repo_root / "data").resolve(),
        (repo_root / ".local").resolve(),
        Path(tempfile.gettempdir()).resolve(),
    )
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def classify_type_b_addr(addr: int) -> str | None:
    """Classify a 32-bit address into its Type B X-E3 v1.32 memory region."""
    for name, key in (
        ("sec1_code", "SEC1_CODE_RANGE"),
        ("sec1_bss", "SEC1_BSS_RANGE"),
        ("sec2_code", "SEC2_CODE_RANGE"),
        ("sec2_bss", "SEC2_BSS_RANGE"),
        ("sec5_osd", "SEC5_OSD_RANGE"),
        ("sec6_aux", "SEC6_AUX_RANGE"),
        ("sec7_wifi", "SEC7_WIFI_RANGE"),
    ):
        lo, hi = CONFIG[key]
        if lo <= addr < hi:
            return name
    return None


def is_arm32_branch(word: int) -> bool:
    """Return True if `word` is a conditional/unconditional ARM32 B or BL (not BLX)."""
    return (word & 0x0E000000) == 0x0A000000 and (word >> 28) != 0xF


def decode_arm32_branch_target(pc: int, word: int) -> int:
    imm24 = word & 0x00FFFFFF
    if imm24 & 0x00800000:
        imm24 -= 0x01000000
    return (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF


def encode_arm32_branch(pc: int, target: int, orig_word: int) -> int:
    delta = target - (pc + 8)
    if (delta & 3) != 0:
        raise ValueError(f"Unaligned ARM32 branch target {target:#x} from {pc:#x}")
    imm24 = delta >> 2
    if not (-0x800000 <= imm24 <= 0x7FFFFF):
        raise ValueError(f"ARM32 branch out of range: {pc:#x} -> {target:#x}")
    return (orig_word & 0xFF000000) | (imm24 & 0x00FFFFFF)


def decode_movw_movt(w1: int, w2: int) -> int:
    imm_lo = ((w1 >> 4) & 0xF000) | (w1 & 0xFFF)
    imm_hi = ((w2 >> 4) & 0xF000) | (w2 & 0xFFF)
    return (imm_hi << 16) | imm_lo


def encode_movw(orig_w: int, val16: int) -> int:
    imm4 = (val16 >> 12) & 0xF
    imm12 = val16 & 0xFFF
    return (orig_w & 0xFFF0F000) | (imm4 << 16) | imm12


def encode_movt(orig_w: int, val16: int) -> int:
    imm4 = (val16 >> 12) & 0xF
    imm12 = val16 & 0xFFF
    return (orig_w & 0xFFF0F000) | (imm4 << 16) | imm12


def arm32_writes_reg(word: int, rd: int) -> bool:
    """Conservative ARM32 check: return True if `word` (other than MOVT) overwrites `rd`."""
    if (word >> 28) == 0xF:
        return False
    op = (word >> 25) & 0x7
    if op in (0, 1):
        # BLX reg clobbers caller-saved registers (r0-r3, r12, r14); BX reg writes none
        if (word & 0x0FFFFFF0) == 0x012FFF30:
            return rd in (0, 1, 2, 3, 12, 14)
        if (word & 0x0FFFFFF0) == 0x012FFF10:
            return False
        # MOVT modifies upper half of Rd as the partner of MOVW, not a clobber
        if (word & 0x0FF00000) == 0x03400000:
            return False
        # MOVW to the same Rd starts a new constant load
        if (word & 0x0FF00000) == 0x03000000:
            return ((word >> 12) & 0xF) == rd
        opcode = (word >> 21) & 0xF
        if opcode in (8, 9, 10, 11):  # TST, TEQ, CMP, CMN do not write Rd
            return False
        return ((word >> 12) & 0xF) == rd
    if op in (2, 3):
        # LDR / LDRB (L bit == 1) writes Rt (bits 15..12)
        return bool((word >> 20) & 1) and ((word >> 12) & 0xF) == rd
    if op == 4:
        # LDM (L bit == 1) writes all registers in the register list mask
        return bool((word >> 20) & 1) and bool(word & (1 << rd))
    if op == 5 and ((word >> 24) & 1):
        # BL clobbers AAPCS caller-saved registers
        return rd in (0, 1, 2, 3, 12, 14)
    return False


def arm32_is_control_barrier(word: int) -> bool:
    """Return True for unconditional B, BX LR, or POP {..., pc} to prevent cross-block pairing."""
    return (
        (word & 0xFF000000) == 0xEA000000
        or word == 0xE12FFF1E
        or (word & 0x0FFF8000) == 0x08BD8000
    )


class RamSliceSet:
    """In-memory view of extracted RAM slices loaded from a slice directory's manifest.json."""

    def __init__(self, slices_dir: Path) -> None:
        manifest_path = slices_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"RAM slice manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.by_name: dict[str, tuple[int, bytes]] = {}
        self._words_cache: dict[str, tuple[int, ...]] = {}
        for item in manifest["slices"]:
            buf = (slices_dir / item["file"]).read_bytes()
            self.by_name[item["name"]] = (int(item["vaddr"]), buf)

    def read(self, vaddr: int, size: int) -> bytes | None:
        for base, buf in self.by_name.values():
            if base <= vaddr and vaddr + size <= base + len(buf):
                off = vaddr - base
                return buf[off : off + size]
        return None

    def words(self, name: str) -> tuple[int, ...]:
        if name not in self._words_cache:
            _, buf = self.by_name[name]
            self._words_cache[name] = struct.unpack_from(f"<{len(buf) // 4}I", buf, 0)
        return self._words_cache[name]


class AddressOracle:
    """
    Deterministic Type B -> Type A address resolver backed by extracted RAM slices.
    Uses exact byte checks + ARM32 opcode-masked window matching for code regions,
    and cross-firmware MOVW+MOVT verification + piecewise bounds for BSS regions.
    """

    def __init__(self, slices_b: RamSliceSet, slices_a: RamSliceSet) -> None:
        self.tb = slices_b
        self.ta = slices_a
        self._cache: dict[int, tuple[int, str]] = {}
        self._bss2_oracle: dict[int, int] = self._build_sec5_bss2_oracle()

    def _build_sec5_bss2_oracle(self) -> dict[int, int]:
        """Extract exact sec2_bss Type B -> Type A pairs directly from sec5_osd MOVW+MOVT."""
        oracle: dict[int, int] = {}
        if "sec5_osd" not in self.tb.by_name or "sec5_osd" not in self.ta.by_name:
            return oracle
        wb = self.tb.words("sec5_osd")
        wa = self.ta.words("sec5_osd")
        n = min(len(wb), len(wa))
        lo, hi = CONFIG["SEC2_BSS_RANGE"]
        for k in range(n - 1):
            w1b = wb[k]
            if (w1b & 0x0FF00000) != 0x03000000 or (w1b >> 28) == 0xF:
                continue
            rd = (w1b >> 12) & 0xF
            for j in range(1, min(4, n - k)):
                w2b = wb[k + j]
                if (w2b & 0x0FF00000) == 0x03400000 and ((w2b >> 12) & 0xF) == rd and (w2b >> 28) != 0xF:
                    w1a, w2a = wa[k], wa[k + j]
                    if (w1a & 0x0FF0F000) == (w1b & 0x0FF0F000) and (w2a & 0x0FF0F000) == (w2b & 0x0FF0F000):
                        vb = decode_movw_movt(w1b, w2b)
                        va = decode_movw_movt(w1a, w2a)
                        delta = va - vb
                        if lo <= vb < hi and -0x7000 <= delta <= -0x5000:
                            oracle[vb] = va
                    break
        return oracle

    def _match_in_slice(
        self,
        sname: str,
        addr_b: int,
        search_lo_delta: int,
        search_hi_delta: int,
        preferred_band: tuple[int, int] | None = None,
    ) -> tuple[int | None, str]:
        va_b, buf_b = self.tb.by_name[sname]
        va_a, buf_a = self.ta.by_name[sname]
        off_b = addr_b - va_b
        if off_b < 0 or off_b + 4 > len(buf_b):
            return None, "OUT_OF_RANGE"

        # Fast exact byte-context check for sec1_kernel (delta 0 or -0xe0) to handle data/literal words
        if sname == "sec1_kernel":
            for cand_d in (0, -0xE0):
                off_a = off_b + cand_d
                if 0 <= off_a and off_a + 16 <= len(buf_a) and off_b + 16 <= len(buf_b):
                    if buf_b[off_b : off_b + 16] == buf_a[off_a : off_a + 16]:
                        return va_a + off_a, f"exact_ctx({cand_d:+#x})"
                if off_b >= 16 and off_a >= 16 and off_b + 4 <= len(buf_b) and off_a + 4 <= len(buf_a):
                    if buf_b[off_b - 16 : off_b + 4] == buf_a[off_a - 16 : off_a + 4]:
                        return va_a + off_a, f"exact_pre({cand_d:+#x})"
                if off_b >= 8 and off_a >= 8 and off_b + 8 <= len(buf_b) and off_a + 8 <= len(buf_a):
                    if buf_b[off_b - 8 : off_b + 8] == buf_a[off_a - 8 : off_a + 8]:
                        return va_a + off_a, f"exact_mid({cand_d:+#x})"

        if (off_b & 3) != 0:
            # Unaligned data/string address inside code slice: use exact 16-byte substring search
            needle = buf_b[off_b : min(len(buf_b), off_b + 16)]
            if len(needle) >= 8:
                lo = max(0, off_b + search_lo_delta)
                hi = min(len(buf_a), off_b + search_hi_delta + len(needle))
                pos = buf_a.find(needle, lo, hi)
                if pos != -1:
                    return va_a + pos, "exact_bytes"
            return None, "UNALIGNED_NOT_FOUND"

        words_b = self.tb.words(sname)
        words_a = self.ta.words(sname)
        widx_b = off_b // 4

        def scan_window(pre: int, post: int) -> list[int]:
            if widx_b - pre < 0 or widx_b + post > len(words_b):
                return []
            src_w = words_b[widx_b - pre : widx_b + post]
            masks = [sm.arm32_reloc_mask(w) for w in src_w]
            msrc = [w & m for w, m in zip(src_w, masks)]
            plen = pre + post

            lo_w = max(0, (off_b + search_lo_delta) // 4 - pre)
            hi_w = min(len(words_a) - plen, (off_b + search_hi_delta) // 4 - pre)
            if hi_w < lo_w:
                return []

            w0, m0 = msrc[0], masks[0]
            hits: list[int] = []
            for k in range(lo_w, hi_w + 1):
                if (words_a[k] & m0) != w0:
                    continue
                ok = True
                for j in range(1, plen):
                    if (words_a[k + j] & masks[j]) != msrc[j]:
                        ok = False
                        break
                if ok:
                    hits.append(va_a + (k + pre) * 4)
            return hits

        def pick_banded(hits: list[int], pre: int, post: int, prefix: str) -> tuple[int, str] | None:
            if preferred_band is None or len(hits) <= 1:
                return None
            in_band = [h for h in hits if preferred_band[0] <= (h - addr_b) <= preferred_band[1]]
            if len(in_band) == 1:
                return in_band[0], f"{prefix}_band({pre}+{post})"
            if len(in_band) > 1:
                # Disambiguate identical tiny getters using their relocated literal pool word
                lit_off_b = off_b + 24
                if lit_off_b + 4 <= len(buf_b):
                    lit_b = struct.unpack_from("<I", buf_b, lit_off_b)[0]
                    if classify_type_b_addr(lit_b) == "sec2_bss":
                        lit_a, _ = self.resolve(lit_b)
                        lit_hits = [
                            h for h in in_band
                            if (h - va_a + 28) <= len(buf_a)
                            and struct.unpack_from("<I", buf_a, h - va_a + 24)[0] == lit_a
                        ]
                        if len(lit_hits) == 1:
                            return lit_hits[0], f"{prefix}_band_lit({pre}+{post})"
                # Pick hit whose exact word at target matches if any
                exact = [h for h in in_band if words_a[(h - va_a) // 4] == words_b[widx_b]]
                if len(exact) == 1:
                    return exact[0], f"{prefix}_band_exact({pre}+{post})"
            return None

        windows = ((10, 10), (8, 8), (6, 6), (4, 8), (8, 4), (14, 14), (2, 10), (10, 2), (0, 8), (0, 6))
        for pre, post in windows:
            hits = scan_window(pre, post)
            if len(hits) == 1:
                return hits[0], f"masked_unique({pre}+{post})"
            picked = pick_banded(hits, pre, post, "masked")
            if picked is not None:
                return picked
            if len(hits) > 1 and pre >= 10:
                # Rescue duplicate matches (e.g. identical thunk blocks) with wider context windows
                for wpre, wpost in CONFIG["WIDE_MOVWT_WINDOWS"]:
                    wide_hits = scan_window(wpre, wpost)
                    if not wide_hits:
                        continue
                    if len(wide_hits) == 1:
                        return wide_hits[0], f"masked_wide({wpre}+{wpost})"
                    picked = pick_banded(wide_hits, wpre, wpost, "masked_wide")
                    if picked is not None:
                        return picked
                # Fallback: pick hit closest to expected offset
                best = min(hits, key=lambda h: abs((h - va_a) - (addr_b - va_b)))
                return best, f"masked_nearest({len(hits)})"

        # Final fallback for data/table word inside code section: exact 12B/8B search
        for nlen in (16, 12, 8):
            if off_b + nlen <= len(buf_b):
                needle = buf_b[off_b : off_b + nlen]
                if needle == b"\x00" * nlen:
                    continue
                lo = max(0, off_b + search_lo_delta)
                hi = min(len(buf_a), off_b + search_hi_delta + nlen)
                pos = buf_a.find(needle, lo, hi)
                if pos != -1 and buf_a.find(needle, pos + 1, hi) == -1:
                    return va_a + pos, f"data_exact({nlen}B)"

        # Fallback for initialized .data pointer tables inside sec2_main whose entries are sec2_bss pointers
        if sname == "sec2_main":
            bss_lo, bss_hi = CONFIG["SEC2_BSS_RANGE"]
            for rel_start in (0, -8, -4, 4):
                p_off = off_b + rel_start
                if p_off < 0 or p_off + 12 > len(buf_b):
                    continue
                tri = struct.unpack_from("<3I", buf_b, p_off)
                if all(bss_lo <= w < bss_hi for w in tri):
                    reloc_tri = [self.resolve(w)[0] for w in tri]
                    needle = struct.pack("<3I", *reloc_tri)
                    lo = max(0, p_off + search_lo_delta)
                    hi = min(len(buf_a), p_off + search_hi_delta + 12)
                    pos = buf_a.find(needle, lo, hi)
                    if pos != -1 and buf_a.find(needle, pos + 1, hi) == -1:
                        return va_a + pos - rel_start, "data_ptr_table"

        return None, "NOT_FOUND"

    def resolve(self, addr_b: int) -> tuple[int, str]:
        """Resolve any Type B firmware address to its Type A equivalent."""
        if addr_b in self._cache:
            return self._cache[addr_b]

        if addr_b in CONFIG["NON_POINTER_CONSTANTS"]:
            res = (addr_b, "const_skip")
            self._cache[addr_b] = res
            return res

        region = classify_type_b_addr(addr_b)
        if region is None:
            return addr_b, "non_firmware"

        if region in ("sec5_osd", "sec6_aux"):
            res = (addr_b + CONFIG["PLAIN_OSD_AUX_DELTA"], f"uniform_{region}")
        elif region == "sec1_bss":
            res = (addr_b, "sec1_bss_zero_delta")
        elif region == "sec2_bss":
            if addr_b in self._bss2_oracle:
                res = (self._bss2_oracle[addr_b], "bss2_sec5_oracle")
            else:
                delta = (
                    CONFIG["SEC2_BSS_DELTA_LOW"]
                    if addr_b < CONFIG["SEC2_BSS_SPLIT_ADDR"]
                    else CONFIG["SEC2_BSS_DELTA_HIGH"]
                )
                res = (addr_b + delta, f"bss2_piecewise({delta:+#x})")
        elif region == "sec1_code":
            r = CONFIG["SEC1_SEARCH_RADIUS"]
            addr_a, how = self._match_in_slice("sec1_kernel", addr_b, -r, r)
            if addr_a is None:
                raise ValueError(f"Failed to relocate sec1_code address {addr_b:#010x} ({how})")
            res = (addr_a, how)
        elif region == "sec2_code":
            addr_a, how = self._match_in_slice(
                "sec2_main",
                addr_b,
                CONFIG["SEC2_SEARCH_LOW"],
                CONFIG["SEC2_SEARCH_HIGH"],
                preferred_band=CONFIG["SEC2_PREFERRED_BAND"],
            )
            if addr_a is None:
                raise ValueError(f"Failed to relocate sec2_code address {addr_b:#010x} ({how})")
            res = (addr_a, how)
        elif region == "sec7_wifi":
            # Fast narrow-band search first, then full-slice fallback if needed
            addr_a, how = self._match_in_slice(
                "sec7_wifi",
                addr_b,
                CONFIG["SEC7_SEARCH_LOW"],
                CONFIG["SEC7_SEARCH_HIGH"],
                preferred_band=CONFIG["SEC7_PREFERRED_BAND"],
            )
            if addr_a is None and "sec7_wifi" in self.tb.by_name and "sec7_wifi" in self.ta.by_name:
                va_b, _ = self.tb.by_name["sec7_wifi"]
                _, buf_a = self.ta.by_name["sec7_wifi"]
                addr_a, how = self._match_in_slice(
                    "sec7_wifi",
                    addr_b,
                    -(addr_b - va_b),
                    len(buf_a) - (addr_b - va_b),
                    preferred_band=CONFIG["SEC7_PREFERRED_BAND"],
                )
            if addr_a is None:
                raise ValueError(f"Failed to relocate sec7_wifi address {addr_b:#010x} ({how})")
            res = (addr_a, how)
        else:
            raise ValueError(f"Unsupported relocation region '{region}' for {addr_b:#010x}")

        self._cache[addr_b] = res
        return res


def _is_compatible_preimage(old_b: bytes, actual_a: bytes, addr_b: int, addr_a: int) -> bool:
    """Verify Type A preimage bytes are either identical, opcode-compatible ARM32, or shifted pointer."""
    if old_b == actual_a:
        return True
    if len(old_b) == 4 and len(actual_a) == 4:
        wb = struct.unpack("<I", old_b)[0]
        wa = struct.unpack("<I", actual_a)[0]
        mask = sm.arm32_reloc_mask(wb)
        if (wb & mask) == (wa & mask):
            return True
        # Allow relocated firmware pointer (e.g. sec6_aux vtable entry shifted by +0x109000)
        if classify_type_b_addr(wb) is not None and abs(wa - wb) <= 0x200000:
            return True
    return False


def relocate_fmpatch_bytes(
    fmpatch_bytes: bytes,
    slices_b: RamSliceSet,
    slices_a: RamSliceSet,
) -> tuple[bytes, dict[str, Any]]:
    """
    Relocate a Type B FMPATCH.BIN image in memory to Type A and return
    (relocated_bytes, verification_report).
    """
    if len(fmpatch_bytes) < CONFIG["HEADER_SIZE"]:
        raise ValueError("FMPATCH.BIN shorter than 128-byte header")
    if fmpatch_bytes[:8] != CONFIG["FMBPATCH_MAGIC"]:
        raise ValueError(f"Invalid FMBPATCH magic: {fmpatch_bytes[:8]!r}")

    hdr_size, file_size, orig_crc = struct.unpack_from("<III", fmpatch_bytes, 0x0C)
    if hdr_size != CONFIG["HEADER_SIZE"] or file_size != len(fmpatch_bytes):
        raise ValueError(f"Header size/file_size mismatch: hdr={hdr_size:#x}, file={file_size:#x}")
    calc_crc = zlib.crc32(fmpatch_bytes[hdr_size:]) & 0xFFFFFFFF
    if calc_crc != orig_crc:
        raise ValueError(f"Input FMPATCH.BIN CRC32 mismatch: hdr={orig_crc:#010x} calc={calc_crc:#010x}")

    seg_off, seg_cnt = struct.unpack_from("<II", fmpatch_bytes, 0x3C)
    pt_off, pt_sz = struct.unpack_from("<II", fmpatch_bytes, 0x44)
    blob_off, blob_sz = struct.unpack_from("<II", fmpatch_bytes, 0x50)

    if blob_off + blob_sz != file_size:
        raise ValueError("blob_off + blob_sz != file_size")

    out = bytearray(fmpatch_bytes)
    oracle = AddressOracle(slices_b, slices_a)
    report: dict[str, Any] = {
        "input_sha256": hashlib.sha256(fmpatch_bytes).hexdigest(),
        "input_size_bytes": len(fmpatch_bytes),
        "triggers": [],
        "patch_sites": {"total": 0, "relocated_addr": 0, "updated_old_bytes": 0, "updated_new_bytes": 0},
        "seg0_ldr_pools": {"checked": 0, "relocated": 0},
        "seg0_movwt": {"checked": 0, "relocated": 0},
        "seg0_movwt_wide_gaps": 0,
        "seg0_branches": {"checked": 0, "relocated": 0},
        "data_seg_pointers": {"checked": 0, "relocated": 0},
        "large_seg_ptr_tables": {"checked": 0, "relocated": 0},
        "large_seg_sentinel_pointers": {"checked": 0, "relocated": 0},
        "unresolved_warnings": [],
    }

    # --- Stage A: FMBR 3-table triggers ---------------------------------------
    fmbr_magic, tbl_cnt, tbl_off, ent_off, ent_cnt, data_off = struct.unpack_from("<4s5I", out, pt_off)
    if fmbr_magic != CONFIG["FMBR_MAGIC"]:
        raise ValueError(f"Invalid FMBR magic at {pt_off:#x}: {fmbr_magic!r}")
    if tbl_cnt != CONFIG["REQUIRED_TABLE_COUNT"]:
        raise ValueError(f"Expected exactly {CONFIG['REQUIRED_TABLE_COUNT']} FMBR tables, got {tbl_cnt}")

    for t in range(tbl_cnt):
        desc_off = pt_off + tbl_off + t * CONFIG["FMBR_TABLE_DESC_BYTES"]
        start_idx, count, trig_b = struct.unpack_from("<3I", out, desc_off)
        if classify_type_b_addr(trig_b) is not None:
            trig_a, how = oracle.resolve(trig_b)
        else:
            trig_a, how = trig_b, "early_boot_fixed"
        struct.pack_into("<I", out, desc_off + 8, trig_a)
        report["triggers"].append(
            {
                "table": t,
                "start_idx": start_idx,
                "count": count,
                "trigger_b": f"0x{trig_b:08x}",
                "trigger_a": f"0x{trig_a:08x}",
                "delta": f"{trig_a - trig_b:+#x}",
                "method": how,
            }
        )

    # --- Stage B: All FMBR patch sites & data_pool ----------------------------
    report["patch_sites"]["total"] = ent_cnt
    pool_base = pt_off + data_off
    for i in range(ent_cnt):
        e_off = pt_off + ent_off + i * CONFIG["FMBR_PATCH_ENTRY_BYTES"]
        addr_b, sz, old_off, new_off, fl = struct.unpack_from("<5I", out, e_off)
        old_b = bytes(out[pool_base + old_off : pool_base + old_off + sz])
        new_b = bytes(out[pool_base + new_off : pool_base + new_off + sz])

        # Verify Type B preimage first
        actual_b = slices_b.read(addr_b, sz)
        if actual_b != old_b:
            raise ValueError(
                f"Patch #{i} Type B preimage mismatch at {addr_b:#010x}: "
                f"expected={old_b.hex()} actual={actual_b.hex() if actual_b else 'OOB'}"
            )

        addr_a, _how = oracle.resolve(addr_b)
        if addr_a != addr_b:
            struct.pack_into("<I", out, e_off, addr_a)
            report["patch_sites"]["relocated_addr"] += 1

        actual_a = slices_a.read(addr_a, sz)
        if actual_a is None or not _is_compatible_preimage(old_b, actual_a, addr_b, addr_a):
            raise ValueError(
                f"Patch #{i} incompatible Type A preimage: {addr_b:#010x}->{addr_a:#010x} "
                f"old_b={old_b.hex()} actual_a={actual_a.hex() if actual_a else 'OOB'}"
            )
        if actual_a != old_b:
            out[pool_base + old_off : pool_base + old_off + sz] = actual_a
            report["patch_sites"]["updated_old_bytes"] += 1

        # Relocate new_bytes if it contains a relative B/BL or a firmware pointer
        if sz == 4:
            new_w = struct.unpack("<I", new_b)[0]
            updated_w = new_w
            if is_arm32_branch(new_w):
                tgt_b = decode_arm32_branch_target(addr_b, new_w)
                if tgt_b >= CONFIG["PAYLOAD_RAM_MIN"]:
                    tgt_a = tgt_b
                elif classify_type_b_addr(tgt_b) is not None:
                    tgt_a, _ = oracle.resolve(tgt_b)
                else:
                    tgt_a = tgt_b
                if addr_a != addr_b or tgt_a != tgt_b:
                    updated_w = encode_arm32_branch(addr_a, tgt_a, new_w)
            elif classify_type_b_addr(new_w) is not None:
                # Only relocate if old_b was also a data pointer (not an ARM32 instruction)
                old_w = struct.unpack("<I", old_b)[0]
                if classify_type_b_addr(old_w) is not None:
                    updated_w, _ = oracle.resolve(new_w)

            if updated_w != new_w:
                struct.pack_into("<I", out, pool_base + new_off, updated_w)
                report["patch_sites"]["updated_new_bytes"] += 1

    # --- Stage C: Payload seg[0] (.text) firmware references ------------------
    vaddr0, memsz0, _, boff0, flags0 = struct.unpack_from("<5I", out, seg_off)
    if flags0 != CONFIG["SEG_FLAG_PROGBITS"]:
        raise ValueError(f"Expected seg[0] to be PROGBITS (0x5), got {flags0:#x}")
    seg0_file_off = blob_off + boff0
    words0 = list(struct.unpack_from(f"<{memsz0 // 4}I", out, seg0_file_off))

    # C1: Identify all LDR Rd, [PC, #imm] literal pool word indices
    ldr_pool_indices: set[int] = set()
    for k, w in enumerate(words0):
        if (w & 0x0F7F0000) == 0x051F0000 and (w >> 28) != 0xF:
            u = (w >> 23) & 1
            imm12 = w & 0xFFF
            pool_off = (k * 4 + 8) + (imm12 if u else -imm12)
            if 0 <= pool_off <= memsz0 - 4 and (pool_off & 3) == 0:
                ldr_pool_indices.add(pool_off // 4)

    for idx in sorted(ldr_pool_indices):
        val_b = words0[idx]
        region = classify_type_b_addr(val_b)
        if region is None:
            continue
        report["seg0_ldr_pools"]["checked"] += 1
        try:
            val_a, _ = oracle.resolve(val_b)
        except ValueError as exc:
            report["unresolved_warnings"].append(f"seg0_ldr[{vaddr0 + idx * 4:#x}]: {exc}")
            continue
        if val_a != val_b:
            words0[idx] = val_a
            struct.pack_into("<I", out, seg0_file_off + idx * 4, val_a)
            report["seg0_ldr_pools"]["relocated"] += 1

    # C2: Relocate MOVW + MOVT pairs in seg[0] (skip literal pool slots, stop on Rd clobber/barrier)
    max_gap = CONFIG["MOVWT_MAX_GAP_INSNS"]
    for k in range(len(words0) - 1):
        if k in ldr_pool_indices:
            continue
        w1 = words0[k]
        if (w1 & 0x0FF00000) != 0x03000000 or (w1 >> 28) == 0xF:
            continue
        cond1 = w1 >> 28
        rd = (w1 >> 12) & 0xF
        for j in range(1, min(max_gap + 1, len(words0) - k)):
            if (k + j) in ldr_pool_indices:
                break
            w2 = words0[k + j]
            cond2 = w2 >> 28
            # Skip instructions predicated on the exact opposite condition (e.g. MOVWEQ between MOVWNE/MOVTNE)
            if cond1 != 0xE and cond2 == (cond1 ^ 1):
                continue
            if (w2 & 0x0FF00000) == 0x03400000 and ((w2 >> 12) & 0xF) == rd and cond2 != 0xF:
                val_b = decode_movw_movt(w1, w2)
                region = classify_type_b_addr(val_b)
                if region is not None:
                    report["seg0_movwt"]["checked"] += 1
                    try:
                        val_a, _ = oracle.resolve(val_b)
                    except ValueError as exc:
                        report["unresolved_warnings"].append(f"seg0_movwt[{vaddr0 + k * 4:#x}]: {exc}")
                        break
                    if val_a != val_b:
                        new_w1 = encode_movw(w1, val_a & 0xFFFF)
                        new_w2 = encode_movt(w2, (val_a >> 16) & 0xFFFF)
                        words0[k] = new_w1
                        words0[k + j] = new_w2
                        struct.pack_into("<I", out, seg0_file_off + k * 4, new_w1)
                        struct.pack_into("<I", out, seg0_file_off + (k + j) * 4, new_w2)
                        report["seg0_movwt"]["relocated"] += 1
                        if j > 5:
                            report["seg0_movwt_wide_gaps"] += 1
                break
            if arm32_writes_reg(w2, rd) or arm32_is_control_barrier(w2):
                break

    # C3: Relocate direct ARM32 B/BL instructions in seg[0] targeting firmware
    for k, w in enumerate(words0):
        if k in ldr_pool_indices or not is_arm32_branch(w):
            continue
        pc = vaddr0 + k * 4
        tgt_b = decode_arm32_branch_target(pc, w)
        region = classify_type_b_addr(tgt_b)
        if region is None:
            continue
        report["seg0_branches"]["checked"] += 1
        tgt_a, _ = oracle.resolve(tgt_b)
        if tgt_a != tgt_b:
            new_w = encode_arm32_branch(pc, tgt_a, w)
            words0[k] = new_w
            struct.pack_into("<I", out, seg0_file_off + k * 4, new_w)
            report["seg0_branches"]["relocated"] += 1

    # --- Stage D: Data-segment pointer tables (small segments + verified XpxT headers in large segments) ---
    large_threshold = CONFIG["LARGE_SEG_THRESHOLD_BYTES"]
    xpxt_magic = CONFIG["XPXT_STRUCT_MAGIC"]
    xpxt_offsets = CONFIG["XPXT_OSD_PTR_WORD_OFFSETS"]
    for s_idx in range(1, seg_cnt):
        vaddr_s, memsz_s, _, boff_s, flags_s = struct.unpack_from(
            "<5I", out, seg_off + s_idx * CONFIG["SEG_ENTRY_BYTES"]
        )
        if flags_s != CONFIG["SEG_FLAG_PROGBITS"]:
            continue
        s_file_off = blob_off + boff_s
        n_w = memsz_s // 4
        s_words = struct.unpack_from(f"<{n_w}I", out, s_file_off)

        if memsz_s > large_threshold:
            # Mixed large .rodata/asset segments contain packed uint16 coordinates that look like
            # firmware addresses; only relocate verified sec5_osd pointers anchored by "XpxT".
            max_off = max(xpxt_offsets)
            for k in range(n_w - max_off):
                if s_words[k] != xpxt_magic:
                    continue
                cand_vals = [s_words[k + off] for off in xpxt_offsets]
                if not all(classify_type_b_addr(v) == "sec5_osd" and (v & 3) == 0 for v in cand_vals):
                    continue
                for off, val_b in zip(xpxt_offsets, cand_vals):
                    report["large_seg_ptr_tables"]["checked"] += 1
                    val_a, _ = oracle.resolve(val_b)
                    if val_a != val_b:
                        struct.pack_into("<I", out, s_file_off + (k + off) * 4, val_a)
                        report["large_seg_ptr_tables"]["relocated"] += 1

            # Also relocate firmware pointers inside sentinel-terminated descriptor structs
            # (preceded by 0 and followed by 0xfffffffe) that are not anchored by XpxT headers.
            sentinel = CONFIG["LARGE_SEG_SENTINEL_WORD"]
            for k in range(1, n_w - 1):
                val_b = s_words[k]
                if s_words[k - 1] != 0 or s_words[k + 1] != sentinel:
                    continue
                if (val_b & 3) != 0:
                    continue
                region = classify_type_b_addr(val_b)
                if region is None or region == "sec1_bss":
                    continue
                # Skip words already relocated by the XpxT rule above.
                if struct.unpack_from("<I", out, s_file_off + k * 4)[0] != val_b:
                    continue
                report["large_seg_sentinel_pointers"]["checked"] += 1
                try:
                    val_a, _ = oracle.resolve(val_b)
                except ValueError as exc:
                    report["unresolved_warnings"].append(
                        f"seg[{s_idx}] sentinel+{k * 4:#x}: {exc}"
                    )
                    continue
                if val_a != val_b:
                    struct.pack_into("<I", out, s_file_off + k * 4, val_a)
                    report["large_seg_sentinel_pointers"]["relocated"] += 1
            continue

        for k, val_b in enumerate(s_words):
            region = classify_type_b_addr(val_b)
            if region is None or region == "sec1_bss":
                continue
            if (val_b & 3) != 0:
                continue
            report["data_seg_pointers"]["checked"] += 1
            try:
                val_a, _ = oracle.resolve(val_b)
            except ValueError as exc:
                report["unresolved_warnings"].append(f"seg[{s_idx}]+{k * 4:#x}: {exc}")
                continue
            if val_a != val_b:
                struct.pack_into("<I", out, s_file_off + k * 4, val_a)
                report["data_seg_pointers"]["relocated"] += 1

    # --- Stage E: Recompute IEEE CRC32 over body[0x80:] -----------------------
    new_crc = zlib.crc32(out[hdr_size:]) & 0xFFFFFFFF
    struct.pack_into("<I", out, 0x14, new_crc)

    result_bytes = bytes(out)
    report["output_sha256"] = hashlib.sha256(result_bytes).hexdigest()
    report["output_crc32"] = f"0x{new_crc:08x}"
    report["output_size_bytes"] = len(result_bytes)
    return result_bytes, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Relocate X-E3 v1.32 Type B FMPATCH.BIN to Type A using extracted RAM slices."
    )
    parser.add_argument("--input", type=Path, required=True, help="Path to Type B FMPATCH.BIN")
    parser.add_argument("--type-b-slices", type=Path, required=True, help="Type B ram_slices dir")
    parser.add_argument("--type-a-slices", type=Path, required=True, help="Type A ram_slices dir")
    parser.add_argument("--output", type=Path, required=True, help="Output Type A FMPATCH.BIN path")
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON report path")
    args = parser.parse_args(argv)

    repo_root = find_repo_root()
    if not _is_safe_output_path(args.output, repo_root):
        print(f"[ERROR] Refusing to write output outside build/, data/, .local/, or temp: {args.output}", file=sys.stderr)
        return 1
    if args.report is not None and not _is_safe_output_path(args.report, repo_root):
        print(f"[ERROR] Refusing to write report outside build/, data/, .local/, or temp: {args.report}", file=sys.stderr)
        return 1

    try:
        slices_b = RamSliceSet(args.type_b_slices)
        slices_a = RamSliceSet(args.type_a_slices)
        relocated, report = relocate_fmpatch_bytes(args.input.read_bytes(), slices_b, slices_a)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(relocated)
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
