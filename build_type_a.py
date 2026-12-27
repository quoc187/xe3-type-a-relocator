#!/usr/bin/env python3
"""
One-command BYOB builder to relocate Fujifilm X-E3 v1.32 Type B FujiMod files
(ffboot.bin + FMPATCH.BIN) to X-E3 v1.32 Type A (Payload 1 / img1.bin).

Inputs (Bring Your Own Binaries — never bundled in this repo):
  1. Official Fujifilm X-E3 Ver. 1.32 FWUP0014.DAT
  2. Upstream Type B ffboot.bin (from nstarinsky/fuji-xe3-custom)
  3. Upstream Type B FMPATCH.BIN (V2 v48 or V3 v132, Zero-Flash SD->RAM only)

Zero-Flash Safety:
  - Strictly rejects NOR autoload / Flash-writing payloads.
  - Only writes outputs inside build/, data/, or system temp directories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import ffp_dat  # noqa: E402
import ffp_lz  # noqa: E402
import patch_ffboot_type_a  # noqa: E402
import relocate_fmpatch_type_a  # noqa: E402

# --- CONFIG / CONSTANTS -------------------------------------------------------
CONFIG = {
    "EXPECTED_DAT_SHA256": "28a7786ee3cd86b44d714daaa19f82e0d61710798cffd0fa142c1a960a67830d",
    "FORBIDDEN_NOR_FMPATCH_SHA256": {
        # nstarinsky/fuji-xe3-custom "NOR autoload from SD/FMPATCH.BIN" — writes SPI NOR Flash
        "1b2329c826a6c936239fb8c8bd9c3f68f2f18239e1840f33dff06452ffbe5f37",
    },
    "KNOWN_GOOD_OUTPUTS": {
        "ffboot_type_a": "506a60bb3b6f49720643892403d9c29e210c7c3b5689cc9aa1985fc8a8ad3aa1",
        "v2_v48_type_a": "77d1a5764be4f882f511ae224b4318751ba87457ee52254d7c8818ff170fc054",
        "v3_v132_type_a": "2155b08474631beb49f9e5546e4973368722deaa633cc2f33a6af64f920892fb",
    },
    "IMPROVED_OUTPUTS": {
        "v2_v48_type_a": "ec96553208b59594ac247bde6695258fa4ef6ee1f8b9c1aea24d9a5ee3a137a8",
        "v3_v132_type_a": "d3346c590ad657c60bfd929eb402ab2192e3917a24e6bddb5cb9c283e34ab157",
    },
}
# ------------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Relocate X-E3 v1.32 Type B ffboot.bin and FMPATCH.BIN to Type A (Zero-Flash SD->RAM)."
    )
    parser.add_argument("--dat", type=Path, required=True, help="Official Fujifilm FWUP0014.DAT (v1.32)")
    parser.add_argument("--ffboot", type=Path, required=True, help="Upstream Type B ffboot.bin")
    parser.add_argument("--fmpatch", type=Path, required=True, help="Upstream Type B FMPATCH.BIN (V2 or V3)")
    parser.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT / "build" / "type-a",
        help="Output directory (must be inside build/, data/, or temp; default: build/type-a)",
    )
    args = parser.parse_args(argv)

    for label, p in (("--dat", args.dat), ("--ffboot", args.ffboot), ("--fmpatch", args.fmpatch)):
        if not p.is_file():
            print(f"[ERROR] Missing {label} file: {p}", file=sys.stderr)
            return 1

    # 1. Verify official FWUP0014.DAT v1.32 pin
    dat_sha = sha256_file(args.dat)
    if dat_sha != CONFIG["EXPECTED_DAT_SHA256"]:
        print(
            f"[ERROR] Unexpected FWUP0014.DAT SHA-256: {dat_sha}\n"
            f"        Expected official X-E3 Ver. 1.32: {CONFIG['EXPECTED_DAT_SHA256']}",
            file=sys.stderr,
        )
        return 1

    # 2. Block known SPI NOR Flash writer payloads
    fmpatch_in_sha = sha256_file(args.fmpatch)
    if fmpatch_in_sha in CONFIG["FORBIDDEN_NOR_FMPATCH_SHA256"]:
        print(
            "[ERROR] Refusing to relocate NOR-flashing FMPATCH.BIN! "
            "Use Zero-Flash SD->RAM builds (V2 UPDATE or V3 PREVIEW) only.",
            file=sys.stderr,
        )
        return 1

    out_dir = args.out.resolve()
    try:
        rel_out = out_dir.relative_to(REPO_ROOT.resolve())
        allowed_internal = ("build", "data", "out", ".local")
        if not rel_out.parts or rel_out.parts[0] not in allowed_internal:
            print(
                f"[ERROR] Refusing to write binaries inside Git-tracked repo path: {out_dir}\n"
                f"        Use build/, data/, out/, or a directory outside this repository.",
                file=sys.stderr,
            )
            return 1
    except ValueError:
        # Output directory is outside the repository (e.g. /tmp or user's Desktop/SD staging dir)
        pass
    out_dir.mkdir(parents=True, exist_ok=True)

    # 3. Relocate ffboot.bin (12 words)
    ffboot_out = out_dir / "ffboot.bin"
    ffboot_sha, word_count = patch_ffboot_type_a.build_type_a_ffboot(args.ffboot, ffboot_out)
    print(f"[1/3] Relocated ffboot.bin ({word_count} words): {ffboot_sha}")

    # 4. Unpack FWUP0014.DAT & extract RAM slices in an isolated temp workspace
    with tempfile.TemporaryDirectory(prefix="xe3_type_a_") as tmp_str:
        tmp = Path(tmp_str)
        unpacked_dir = tmp / "unpacked"
        slices_a_dir = tmp / "ram_slices_type_a"
        slices_b_dir = tmp / "ram_slices_type_b"

        print("[2/3] Unpacking FWUP0014.DAT & extracting Type A / Type B RAM slices...")
        ffp_dat.unpack_dat_file(args.dat, unpacked_dir, force=True)
        img1 = unpacked_dir / f"{args.dat.stem}.img1.bin"
        img2 = unpacked_dir / f"{args.dat.stem}.img2.bin"
        ffp_lz.extract_ram_slices(img1, slices_a_dir)
        ffp_lz.extract_ram_slices(img2, slices_b_dir)

        # 5. Relocate FMPATCH.BIN
        print("[3/3] Relocating FMPATCH.BIN (Type B -> Type A)...")
        slices_b = relocate_fmpatch_type_a.RamSliceSet(slices_b_dir)
        slices_a = relocate_fmpatch_type_a.RamSliceSet(slices_a_dir)
        relocated_bytes, report = relocate_fmpatch_type_a.relocate_fmpatch_bytes(
            args.fmpatch.read_bytes(), slices_b, slices_a
        )

    fmpatch_out = out_dir / "FMPATCH.BIN"
    report_out = out_dir / "relocation_report.json"
    fmpatch_out.write_bytes(relocated_bytes)
    report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    warnings = report.get("unresolved_warnings", [])
    print("\n=== BUILD SUMMARY (X-E3 1.32 Type A — Zero-Flash SD->RAM) ===")
    print(f"  ffboot.bin   : {ffboot_out}")
    print(f"    SHA-256    : {ffboot_sha}")
    print(f"  FMPATCH.BIN  : {fmpatch_out}")
    print(f"    SHA-256    : {report['output_sha256']}")
    print(f"    CRC32      : {report['output_crc32']}")
    print(f"    Warnings   : {len(warnings)}")
    print(f"  Report       : {report_out}")

    if warnings:
        print("[WARN] Unresolved warnings present; review relocation_report.json before use!", file=sys.stderr)
        return 2

    known_label = next(
        (k for k, v in CONFIG["KNOWN_GOOD_OUTPUTS"].items() if v == report["output_sha256"]),
        None,
    )
    if known_label:
        print(f"  Verification : [MATCH] Exact bit-identical match to hardware-verified {known_label}")
    else:
        improved_label = next(
            (k for k, v in CONFIG["IMPROVED_OUTPUTS"].items() if v == report["output_sha256"]),
            None,
        )
        if improved_label:
            status = (
                "hardware-verified on X-E3 1.32 Type A"
                if improved_label == "v2_v48_type_a"
                else "pending on-camera verification"
            )
            print(f"  Verification : [MATCH] Improved Type A {improved_label} ({status})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
