#!/usr/bin/env python3
"""Execute the built wrapper and real captured ROM2, offline with modeled I/O.

Actual ARM instructions execute for the boot selector/copy/admission path,
FLASH_WriteEn/TxData12B/RxCmd/WaitBusy, Cache_Flush, WDG, OEM IRQ registration
and OEM native command handler. SPI electrical timing, eFuse reads, RTOS task
signals and watchdog oscillator/reset are modeled; this is not hardware proof.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
import struct
from pathlib import Path

from unicorn import Uc, UcError, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_MCLASS, UC_MODE_THUMB
from unicorn.arm_const import *

FLASH = 0x08000000
RAM = 0x10000000
SPIC = 0x40020000
STOP = 0x10033000
EXPECTED_PREFIX = "4a80d5e7da5d0827917bdce5fc4f414c6a528a949ce729c6c3c6fd89b48ecd36"
POLICIES = {"oneshot": 0, "resident_trial": 1, "resident": 2}
WITNESS_NAMES = "magic version policy phase error incoming_primask entry_sp entry_lr starts successes selection_before selection_after watchdog_before watchdog_owned watchdog_after calls last_operation last_result pending_reset oem_crc32 original_irq original_sbrk sbrk_break max_sbrk candidate_pointer ram_patch_count healthy_marked reserved".split()


def word(data: bytes | bytearray, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def unary(count: int, words: int = 512) -> bytes:
    if not 0 <= count <= 32 * words:
        raise ValueError("Outside unary capacity")
    full, rem = divmod(count, 32)
    return b"\0" * (full * 4) + (struct.pack("<I", (0xFFFFFFFF << rem) & 0xFFFFFFFF) if full < words else b"") + b"\xff" * (max(0, words - full - 1) * 4)


class Machine:
    def __init__(self, flash: bytes, rom: bytes, sram: bytes, artifact: Path,
                 ignore_program_offsets=(), watchdog=0):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        for address, size in [(0, 0x80000), (FLASH, 0x200000), (RAM, 0x40000), (0x40000000, 0x100000), (0xE0000000, 0x10000)]:
            self.uc.mem_map(address, size)
        self.uc.mem_write(0, rom)
        self.uc.mem_write(FLASH, flash)
        self.uc.mem_write(RAM, sram)
        self.uc.mem_write(STOP, b"\x00\xbe")
        self.symbols = {k: int(v, 16) for k, v in json.loads((artifact / "symbols.json").read_text()).items()}
        self.artifact = artifact
        self.flash_initial = flash
        self.regs = collections.defaultdict(int)
        self.regs[0x400002FC] = 0
        self.regs[0x40002800] = watchdog
        self.regs[0x40003C04] = 2
        self.tx = bytearray()
        self.rx = bytearray()
        self.wel = False
        self.programs = []
        self.spi_transactions = []
        self.rom_entries = collections.Counter()
        self.returned = False
        self.reached_oem = False
        self.stop_at_oem = False
        self.ignore_program_offsets = set(ignore_program_offsets)
        self.skipped_task_signals = []
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self.memory_write, begin=0x40000000, end=0x400FFFFF)
        self.uc.hook_add(UC_HOOK_MEM_READ, self.memory_read, begin=0x40000000, end=0x400FFFFF)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self.forbid_cpu_flash_write, begin=FLASH, end=FLASH + 0x1FFFFF)
        self.uc.hook_add(UC_HOOK_CODE, self.code)

    def put32(self, address, value):
        self.uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))

    def get32(self, address):
        return word(self.uc.mem_read(address, 4), 0)

    def memory_read(self, uc, access, address, size, value, data):
        if address == SPIC + 0x60:
            item = self.rx.pop(0) if self.rx else 0
            uc.mem_write(address, item.to_bytes(size, "little"))
        elif address == SPIC + 0x28:
            uc.mem_write(address, (4).to_bytes(size, "little"))  # BUSY0, TX empty1
        else:
            uc.mem_write(address, int(self.regs[address]).to_bytes(size, "little"))

    def memory_write(self, uc, access, address, size, value, data):
        if address == SPIC + 0x60:
            self.tx.extend(int(value).to_bytes(size, "little"))
            return
        if address == SPIC + 8 and value == 1:
            stream = bytes(self.tx)
            self.tx.clear()
            if not stream:
                raise AssertionError("SPIC start with empty transmit FIFO")
            opcode = stream[0]
            self.spi_transactions.append({"opcode": opcode, "tx_hex": stream.hex()})
            if opcode == 0x05:
                self.rx = bytearray([2 if self.wel else 0] * max(1, self.regs[SPIC + 4]))
            elif opcode == 0x06:
                self.wel = True
            elif opcode == 0x02:
                if not self.wel or len(stream) != 8:
                    raise AssertionError(("Unexpected program ABI", self.wel, stream.hex()))
                offset = int.from_bytes(stream[1:4], "big")
                if offset != 0x5004 and not 0x3000 <= offset < 0x4000:
                    raise AssertionError(f"Program escaped counters/selection: {offset:x}")
                before = bytes(uc.mem_read(FLASH + offset, 4))
                after = bytes(a & b for a, b in zip(before, stream[4:]))
                self.programs.append({"offset": offset, "before": before.hex(), "requested": stream[4:].hex(), "ignored": offset in self.ignore_program_offsets})
                if offset not in self.ignore_program_offsets:
                    uc.mem_write(FLASH + offset, after)
                self.wel = False
            else:
                raise AssertionError(f"Unapproved SPI opcode {opcode:02x}")
        self.regs[address] = value
        if address == 0x40003C04:
            self.regs[address] = value | 2  # cache flush complete
        elif address == 0x400002FC:
            self.regs[address] = value & ~4  # RDP key request handshake, RDP enable remains0
        elif address == 0x40002800:
            self.regs[address] = value & ~((1 << 31) | (1 << 24))  # W1C / refresh pulse
        elif address == 0x4008007C:
            self.regs[address] = self.regs.get("host_status", 0) & ~value
            self.regs["host_status"] = self.regs[address]

    @staticmethod
    def forbid_cpu_flash_write(uc, access, address, size, value, data):
        raise AssertionError(f"CPU direct write to Flash mapping: {address:x}")

    def skip(self, value=0):
        self.uc.reg_write(UC_ARM_REG_R0, value)
        self.uc.reg_write(UC_ARM_REG_PC, self.uc.reg_read(UC_ARM_REG_LR))

    def code(self, uc, address, size, data):
        if address in (0x7E78, 0x7EE0, 0x7FE0, 0x8050, 0x8164, 0x6028, 0xE3E4, 0xE440, 0xE460, 0xE2D8, 0x1000ACEC, 0x1000AC18):
            self.rom_entries[f"0x{address:08x}"] += 1
        if address == 0x755C:
            # Captured physical eFuse D3=FF; hardware peripheral only is modeled.
            out = uc.reg_read(UC_ARM_REG_R2)
            efuse_offset = uc.reg_read(UC_ARM_REG_R1)
            if efuse_offset != 0xD3:
                raise AssertionError(f"Unexpected eFuse byte requested {efuse_offset:x}")
            uc.mem_write(out, b"\xff")
            self.skip(1)
        elif address in (0x10006BFC, 0x10006E3C, 0x10006E50):
            self.skipped_task_signals.append(f"0x{address:08x}")
            self.skip(0)
        elif address == 0x100076F8 and self.stop_at_oem:
            self.reached_oem = True
            uc.emu_stop()
        elif address == STOP:
            self.returned = True
            uc.emu_stop()

    def call(self, address, args=(), sp=0x1003EE00, max_instructions=1_000_000):
        for register, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            self.uc.reg_write(register, value & 0xFFFFFFFF)
        self.uc.reg_write(UC_ARM_REG_SP, sp)
        self.uc.reg_write(UC_ARM_REG_LR, STOP | 1)
        self.returned = False
        self.uc.emu_start(address | 1, 0, count=max_instructions)
        if not self.returned:
            raise AssertionError(f"Did not return: PC={self.uc.reg_read(UC_ARM_REG_PC):x}")
        return self.uc.reg_read(UC_ARM_REG_R0)

    def boot(self, sp=0x1003EDFC):
        self.uc.mem_write(sp, bytes(0x80))
        self.put32(sp+0x18, self.get32(FLASH+0x5000))  # local initialized before the focused entry
        self.uc.reg_write(UC_ARM_REG_SP, sp)
        self.uc.reg_write(UC_ARM_REG_R4, 0x10000318)
        self.uc.reg_write(UC_ARM_REG_R7, 0x10000318)
        self.uc.reg_write(UC_ARM_REG_R9, 0)
        self.uc.reg_write(UC_ARM_REG_R11, sp + 0x38)
        self.put32(0x10000318, 0)
        self.stop_at_oem = True
        self.uc.emu_start(0x0800058F, 0, count=6_000_000)
        self.stop_at_oem = False
        if not self.reached_oem:
            raise AssertionError(f"No original entry: PC={self.uc.reg_read(UC_ARM_REG_PC):x}")
        # The captured boot function BLX at9e4 links to9e6|1.
        assert self.uc.reg_read(UC_ARM_REG_SP) == sp
        return self.witness()

    def witness(self):
        data = bytes(self.uc.mem_read(0x10031C00, 128))
        values = struct.unpack_from("<28I", data)
        result = dict(zip(WITNESS_NAMES, values))
        result["build"] = data[112:128].rstrip(b"\0").decode("ascii", "replace")
        return result

    def flash(self):
        return bytes(self.uc.mem_read(FLASH, 0x200000))

    def oem_handoff(self):
        # Run actual OEM BSS memset, libc callback-table init and the patched
        # final tail branch through actual ADD8 / ROM InterruptRegister.
        self.call(0xC10, (0x1000B4D0, 0, 0x880))
        self.call(0x10006538)
        self.call(0x10008E56)
        return self.witness()

    def load_resident_only(self):
        self.uc.mem_write(0x10030000,(self.artifact/'resident.bin').read_bytes())
        self.uc.mem_write(0x10031C00,bytes(128))

    def manage(self, op, key=0):
        self.regs[0x4008007C] = self.regs["host_status"] = 0x80
        self.regs[0x4008006C] = 0x87000000
        self.regs[0x400800F8] = 0x53320000 | op
        self.regs[0x4008009C] = key
        self.call(self.get32(0x100001A0), (0,))
        assert self.regs[0x4008006C] & 0x80000000 == 0
        assert self.regs[0x4008007C] == 0
        return self.regs[0x4008009C], self.witness()


def active_flash(original: bytes, artifact: Path, starts=0, successes=0, selection=0xFFFFFFFE):
    flash = bytearray(original)
    flash[0x2000:0x3000] = (artifact / "candidate-sector-00002000.bin").read_bytes()
    flash[0x3000:0x3800] = unary(starts)
    flash[0x3800:0x4000] = unary(successes)
    struct.pack_into("<II", flash, 0x5000, FLASH + 0x2000, selection)
    return bytes(flash)


def preserved(original: bytes, after: bytes):
    for start, end in [(0, 0x2000), (0x4000, 0x5000), (0x5008, 0x200000)]:
        assert after[start:end] == original[start:end], f"Preserved range differs {start:x}..{end:x}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flash", type=Path, required=True)
    parser.add_argument("--rom", type=Path, required=True)
    parser.add_argument("--sram", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    original, rom, sram = args.flash.read_bytes(), args.rom.read_bytes(), args.sram.read_bytes()
    assert hashlib.sha256(original[:0x10000]).hexdigest() == EXPECTED_PREFIX
    cases, entry_counts = [], collections.Counter()
    for mode in POLICIES:
        artifact = args.artifacts / mode
        m = Machine(active_flash(original, artifact), rom, sram, artifact)
        witness = m.boot()
        assert witness["magic"] == 0x32533752 and witness["phase"] == 2 and witness["error"] == 0, witness
        expected_select = 0xFFFFFFFE if mode == "resident" else 0xFFFFFFFC
        assert word(m.flash(), 0x5004) == expected_select
        assert witness["ram_patch_count"] == 3 and witness["watchdog_owned"] == 1
        assert witness["entry_sp"] == 0x1003EDFC and witness["entry_lr"] == 0x080009E7
        assert m.uc.reg_read(UC_ARM_REG_PRIMASK) == 0
        after = m.oem_handoff()
        assert after["phase"] == 3 and after["error"] == 0 and after["watchdog_owned"] == 0, after
        if mode != "oneshot":
            assert after["starts"] == after["successes"] == 1 and after["healthy_marked"] == 1
        assert m.get32(0x100001A0) == m.symbols["stage2_irq"] | 1
        reply, health = m.manage(0)
        assert reply == 0x32533752 and health["calls"] == 1
        assert m.manage(2)[0] == 0x00010000
        assert m.manage(3, 0)[0] == 0xFFFFFFFF  # wrong mutation key cannot request reset
        preserved(original, m.flash())
        cases.append({"case": mode + "_real_boot_oem_irq_health_query", "state": after, "programs": m.programs})
        entry_counts.update(m.rom_entries)
    # Existing firmware attach/detach needs no app instruction patches or Flash.
    artifact=args.artifacts/'resident'
    m=Machine(original,rom,sram,artifact,watchdog=1);m.load_resident_only()
    assert m.call(m.symbols['stage2_attach_live'])==0
    assert m.get32(0x1000106C)==m.symbols['stage2_bounded_sbrk']|1
    assert m.call(0x3029C,(1024,))==0x10017000  # actual ROM libc sbrk trampoline
    assert m.get32(0x1000B508)==0x10017400
    for increase in (0x7FFFFFFF,0x80000000):
        assert m.call(0x3029C,(increase,))==0xFFFFFFFF
        assert m.get32(0x1000B508)==0x10017400
    assert m.call(0x3029C,(0x1002F000-0x10017400,))==0x10017400
    assert m.call(0x3029C,(4,))==0xFFFFFFFF
    assert m.get32(0x1000B508)==0x1002F000
    assert m.manage(0)[0]==0x32533752
    assert m.manage(4,0x53325752)[0]==0
    assert m.get32(0x100001A0)==0x1000ACED and m.get32(0x1000106C)==0x100064C5
    assert m.flash()==original and not m.programs
    assert bytes(m.uc.mem_read(0x10005000,0x605C))==sram[0x5000:0xB05C]
    cases.append({'case':'live_attach_actual_rom_sbrk_bounds_query_detach','state':m.witness(),'programs':m.programs})
    entry_counts.update(m.rom_entries)
    # Directly execute the compiled unary parser over representative full-array
    # shapes; this is independent of the Python expected count construction.
    m=Machine(original,rom,sram,artifact);m.load_resident_only()
    rng=random.Random(0x8710)
    valid_counts=list(range(65))+[32*n+k for n in (1,7,31,127,255,511) for k in (0,1,30,31)]
    valid_counts+=[16384]+[rng.randrange(16385) for _ in range(1400)]
    for count in valid_counts:
        m.uc.mem_write(FLASH+0x3000,unary(count))
        assert m.call(m.symbols['counter_count'],(0x3000,))==count
    corrupt=bytearray(b'\xff'*0x800)
    for n in range(650):
        corrupt[:]=unary(rng.randrange(16000))
        # Force a noncanonical word after a deliberately nonzero first word.
        struct.pack_into('<I',corrupt,0,0xFFFFFFFE)
        struct.pack_into('<I',corrupt,4+4*rng.randrange(511),rng.getrandbits(32)&0x7FFFFFFF)
        m.uc.mem_write(FLASH+0x3000,bytes(corrupt))
        assert m.call(m.symbols['counter_count'],(0x3000,))==0xFFFFFFFF
    cases.append({'case':'compiled_full_unary_shape_validation','valid_cases':len(valid_counts),'corrupt_cases':650,'nvm_programs':len(m.programs)})
    assert not m.programs
    # Three consecutive starts without the OEM healthy point cause fallback on
    # the fourth entry; the original image is reached in that same boot.
    for a,s,label in [(3,0,'three_failed_starts'),(0,1,'success_count_ahead'),(16384,16384,'counter_exhausted')]:
        m=Machine(active_flash(original,artifact,a,s),rom,sram,artifact,watchdog=1)
        state=m.boot()
        assert state['phase']==4 and state['ram_patch_count']==0 and state['error']&2,state
        assert word(m.flash(),0x5004)==0xFFFFFFFC and m.regs[0x40002800]==1
        assert [p['offset']for p in m.programs]==[0x5004]
        preserved(original,m.flash())
        cases.append({'case':label+'_same_boot_original_fallback','state':state,'programs':m.programs})
        entry_counts.update(m.rom_entries)
    # A successful start across a unary-word boundary catches up S using only
    # the exact affected words, preserving all original image/ISO bytes.
    m=Machine(active_flash(original,artifact,32,30),rom,sram,artifact,watchdog=1)
    assert m.boot()['starts']==33
    state=m.oem_handoff();assert state['successes']==33 and state['phase']==3
    assert [p['offset']for p in m.programs]==[0x3004,0x3800,0x3804]
    cases.append({'case':'healthy_catchup_crosses_word_boundary','state':state,'programs':m.programs})
    entry_counts.update(m.rom_entries)
    # A completed SPI transaction that fails to change a cell is detected by
    # readback; the wrapper falls back to the untouched original RAM program.
    for mode,ignored in [('resident',0x3000),('oneshot',0x5004)]:
        art=args.artifacts/mode;m=Machine(active_flash(original,art),rom,sram,art,ignore_program_offsets=[ignored],watchdog=1)
        state=m.boot();assert state['phase']==4 and state['error']&4 and state['ram_patch_count']==0,state
        assert m.get32(0x10006580)==0x100064C5 and m.get32(0x1000AE3C)==0x1000ACED
        assert m.regs[0x40002800]==1
        preserved(original,m.flash())
        cases.append({'case':mode+'_ignored_program_detected_fallback','state':state,'programs':m.programs})
        entry_counts.update(m.rom_entries)
    # Never replace another watchdog owner. The existing control word survives.
    m=Machine(active_flash(original,artifact),rom,sram,artifact,watchdog=0x40A5001F)
    state=m.boot();assert state['phase']==4 and state['error']&64 and m.regs[0x40002800]==0x40A5001F
    cases.append({'case':'preexisting_watchdog_owner_preserved','state':state,'programs':m.programs})
    # Recovery command first acknowledges through actual ACED, selects original
    # and then arms a short reset. Oscillator/reset itself remains a live gate.
    m=Machine(active_flash(original,artifact),rom,sram,artifact,watchdog=1)
    m.boot();m.oem_handoff();reply,state=m.manage(3,0x53325752)
    assert reply==0 and state['pending_reset']==1 and word(m.flash(),0x5004)==0xFFFFFFFC
    assert ((m.regs[0x40002800]>>16)&255)==0xA5
    preserved(original,m.flash())
    cases.append({'case':'management_select_original_ack_then_short_watchdog','state':state,'programs':m.programs})
    entry_counts.update(m.rom_entries)
    # Private normal-array program helper cannot address candidate/Boot/ISO,
    # ready marker, metadata pointer or unaligned words.
    m=Machine(original,rom,sram,artifact);m.load_resident_only()
    for offset in (0,0x2000,0x2FFC,0x3001,0x4000,0x5000,0x5008,0x8000,0x10000,0x11000,0x1FF000,0x200000,0xFFFFFFFF):
        assert m.call(m.symbols['program_word'],(offset,0))==0
    assert not m.programs and m.flash()==original
    cases.append({'case':'program_helper_whitelist_rejections','rejected_offsets':13,'programs':m.programs})
    report = {
        "offline_emulator_only": True,
        "artifact_sha256": {mode: {
            name: hashlib.sha256((args.artifacts / mode / name).read_bytes()).hexdigest()
            for name in ("candidate-sector-00002000.bin", "ram-payload.bin", "resident.bin")
        } for mode in POLICIES},
        "actual_rom_executed": dict(entry_counts),
        "cases_passed": len(cases),
        "compiled_unary_parser_cases":len(valid_counts)+650,
        "cases": cases,
        "electrical_timing_or_hardware_watchdog_verified": False,
        "full_oem_rtos_startup_emulated": False,
        "modeled_boundaries": ["SPI peripheral transaction completion/status", "eFuse D3=FF read",
                               "RDP key-request handshake", "cache flush completion", "Three RTOS task-signal helpers",
                               "Watchdog pulse bits only; oscillator/reset timing not simulated"],
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"cases": len(cases), "passed": True, "real_rom_entries": dict(entry_counts)}, indent=2))


if __name__ == "__main__":
    main()
