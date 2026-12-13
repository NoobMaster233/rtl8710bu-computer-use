#!/usr/bin/env python3
"""Build reviewed ROM2 OTA wrappers; no USB or hardware operations exist here."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIRST64K = "4a80d5e7da5d0827917bdce5fc4f414c6a528a949ce729c6c3c6fd89b48ecd36"
ROM_SHA = "68abaad1f7aca564facb80a64ee064740eefc47b3df8f8b55a85130b70e2d7bc"
MODES = {"oneshot": 0, "resident_trial": 1, "resident": 2}


def run(*args: str) -> str:
    result = subprocess.run(args, check=True, text=True, capture_output=True)
    return result.stdout


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def header(length: int, destination: int) -> bytes:
    return b"81958711" + struct.pack("<II", length, destination) + b"\xff" * 16


def build(mode: str, flash: bytes, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    app = flash[0x8040:0xE510]
    flags = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-Os", "-g3", "-ffreestanding", "-fno-builtin",
             "-fno-common", "-fno-strict-aliasing", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
             "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror"]
    run("arm-none-eabi-gcc", *flags, f"-DSTAGE2_POLICY={MODES[mode]}", f"-DOEM_APP_CRC32=0x{zlib.crc32(app):08x}u",
        "-c", str(HERE / "stage2.c"), "-o", str(out / "stage2.o"))
    run("arm-none-eabi-gcc", *flags, "-c", str(HERE / "entry.S"), "-o", str(out / "entry.o"))
    run("arm-none-eabi-gcc", *flags, "-nostdlib", "-Wl,--gc-sections", "-Wl,--build-id=none",
        f"-Wl,-Map={out / 'stage2.map'}", "-T", str(HERE / "stage2.ld"),
        str(out / "entry.o"), str(out / "stage2.o"), "-o", str(out / "stage2.elf"))
    listing = run("arm-none-eabi-objdump", "-d", "-s", str(out / "stage2.elf"))
    (out / "stage2.asm").write_text(listing)
    symbols = {}
    for line in run("arm-none-eabi-nm", "-n", "--defined-only", str(out / "stage2.elf")).splitlines():
        parts = line.split()
        if len(parts) == 3:
            symbols[parts[2]] = int(parts[0], 16)
    (out / "symbols.json").write_text(json.dumps({k: f"0x{v:08x}" for k, v in symbols.items()}, indent=2) + "\n")
    run("arm-none-eabi-objcopy", "-j", ".loader", "-j", ".resident", "-O", "binary", str(out / "stage2.elf"), str(out / "ram-payload.bin"))
    run("arm-none-eabi-objcopy", "-j", ".resident", "-O", "binary", str(out / "stage2.elf"), str(out / "resident.bin"))
    ram = (out / "ram-payload.bin").read_bytes()
    resident = (out / "resident.bin").read_bytes()
    assert len(ram) == symbols["__payload_load_end"] - 0x10005000
    assert len(resident) == symbols["__resident_end"] - symbols["__resident_start"]
    assert ram[8:16] == b"RTKWin\0\xff"
    assert struct.unpack_from("<I", ram)[0] == symbols["stage2_entry"] | 1
    image = header(0, 0x08002020) + header(len(ram), 0x10005000) + ram
    assert len(image) <= 0x1000
    image += b"\xff" * (0x1000 - len(image))
    (out / "candidate-sector-00002000.bin").write_bytes(image)
    (out / "counter-sector-00003000.bin").write_bytes(b"\xff" * 0x1000)
    witnesses = symbols["__state_end"] - symbols["__state_start"]
    (out / "state-zero.bin").write_bytes(bytes(witnesses))
    report = {
        "artifact_only_no_hardware_access": True,
        "mode": mode,
        "rom2_sha256": ROM_SHA,
        "factory_first64k_sha256": FIRST64K,
        "factory_app_crc32": f"0x{zlib.crc32(app):08x}",
        "factory_app_sha256": sha(app),
        "flash_candidate_range": ["0x00002000", "0x00003000"],
        "flash_counter_range": ["0x00003000", "0x00004000"],
        "ordinary_flash_bytes_changed_by_install": "Only erase/rebuild candidate2000 while selectorFC remains original; last FC->F8 commit at5004. Pointer5000/counters3000/scratch4000 unchanged",
        "preserved": {"boot": ["0x00000000", "0x00002000"], "original_app": ["0x00008000", "0x0000f000"],
                      "iso_metadata_and_iso": ["0x00010000", "0x001ff000"], "efuse": True,
                      "ready_marker": ["0x001ff000", "0x001ff020"]},
        "ram_payload_bytes": len(ram),
        "resident_bytes": len(resident),
        "candidate_sha256": sha(image),
        "resident_sha256": sha(resident),
        "ram_payload_sha256": sha(ram),
        "high_ram_reserved": ["0x10030000", "0x10032000"],
        "libc_sbrk_exclusive_ceiling": "0x10020000",
        "witness_address": "0x10031c00",
        "witness_bytes": witnesses,
        "live_attach_entry": f"0x{symbols['stage2_attach_live'] | 1:08x}",
        "management_irq": f"0x{symbols['stage2_irq'] | 1:08x}",
        "management_prefix": "0x53320000",
        "management_mutation_key": "0x53325752",
        "activation_commit_last": [
            {"offset": "0x5004", "expected": "0xfffffffc", "new": "0xfffffff8", "selects_candidate": True, "pointer5000_already_08002000": True},
        ],
        "no_metadata_sector_erase": True,"migration_version":2,"management_version":"0x00020000",
        "version_tag":"R871S2-ROM2-v002","management_only_no_business_task":True,"ram_launcher_mutually_exclusive":True,
        "activation_install_ready": False,
        "remaining_live_gates": ["Same-build cap20000 RAM attach/query/detach and watchdog recovery",
                                 "Actual safe RF and MCE integration before automatic activation", "Physical cold-start acceptance remains deferred"],
        "boot_ram_patches": [
            {"address": "0x10006580", "original": "0x100064c5", "purpose": "Bound libc sbrk via its initialization literal"},
            {"address": "0x1000ae3c", "original": "0x1000aced", "purpose": "Keep original IRQ40 handler behind management callback"},
            {"address": "0x10008e56", "original": "0xbfbff001", "purpose": "Mark healthy only after original dongle IRQ initialization"},
        ],
    }
    (out / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flash", type=Path, required=True)
    parser.add_argument("--rom", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=[*MODES, "all"], default="oneshot")
    args = parser.parse_args()
    flash, rom = args.flash.read_bytes(), args.rom.read_bytes()
    if len(flash) != 0x200000 or sha(flash[:0x10000]) != FIRST64K or sha(rom) != ROM_SHA:
        raise ValueError("Not the identified original ROM2/factory image")
    if flash[0x2000:0x4000] != b"\xff" * 0x2000:
        raise ValueError("Candidate/counter allocation is not empty in this source image")
    results = [build(mode, flash, args.output / mode) for mode in (MODES if args.mode == "all" else [args.mode])]
    print(json.dumps([{k: r[k] for k in ("mode", "ram_payload_bytes", "resident_bytes", "candidate_sha256")} for r in results], indent=2))


if __name__ == "__main__":
    main()
