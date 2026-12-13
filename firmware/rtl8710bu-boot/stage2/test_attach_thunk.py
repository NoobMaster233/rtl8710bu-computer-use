#!/usr/bin/env python3
"""Actual OEM IRQ + attach/reset thunks, with fake peripherals; no USB."""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path
from unicorn.arm_const import UC_ARM_REG_IPSR
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('stage2_emu',HERE/'emulate_stage2.py')
emu=importlib.util.module_from_spec(spec);spec.loader.exec_module(emu)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ['flash','rom','sram','artifact','thunks','output']:p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();flash=a.flash.read_bytes();rom=a.rom.read_bytes();ram=a.sram.read_bytes()
    manifest=json.loads((a.thunks/'manifest.json').read_text());plan=json.loads((a.artifact/'install-plan.json').read_text())
    resident=(a.artifact/'resident.bin').read_bytes();assert hashlib.sha256(resident).hexdigest()==plan['resident_sha256']
    cases=[]
    for kind in ['attach_ok','bad_vfs','sbrk_reached_resident','reset_ok','reset_existing_owner']:
        reset=kind.startswith('reset');thunk=manifest['reset' if reset else 'attach']
        image=(a.thunks/thunk['file']).read_bytes();assert hashlib.sha256(image).hexdigest()==thunk['sha256']
        m=emu.Machine(flash,rom,ram,a.artifact,watchdog=0x40a5001f if kind=='reset_existing_owner' else 1)
        m.load_resident_only();m.uc.mem_write(int(thunk['address'],0),image)
        if kind=='bad_vfs':m.put32(0x1000106c,0x12345679)
        if kind=='sbrk_reached_resident':m.put32(0x1000b508,0x1002f000)
        entry=int(thunk['entry'],0);operation=int(thunk['operation'],0)
        m.put32(0x100001a0,entry);m.regs[0x4008007c]=m.regs['host_status']=0x80
        m.regs[0x4008006c]=0x87000000;m.regs[0x400800f8]=operation;m.regs[0x4008009c]=0xffffffff
        m.uc.reg_write(UC_ARM_REG_IPSR,56)
        m.call(entry,(0,))
        words=struct.unpack('<8I',bytes(m.uc.mem_read(int(thunk['witness'],0),32)))
        answer=m.regs[0x4008009c]
        assert words[:3]==(0x31413253,operation,56) and answer==words[3],words
        assert m.regs[0x4008006c]&0x80000000==0 and m.regs[0x4008007c]==0
        assert not m.programs and not m.spi_transactions
        assert m.rom_entries['0x1000acec']==1 and m.rom_entries['0x1000ac18']==1
        if kind=='attach_ok':
            assert answer==0 and m.get32(0x100001a0)==m.symbols['stage2_irq']|1
            assert words[5]==m.symbols['stage2_bounded_sbrk']|1
            assert m.manage(0)[0]==0x32533752 and m.manage(2)[0]==0x10000
            assert m.manage(4,0x53325752)[0]==0
            assert m.get32(0x100001a0)==0x1000aced and m.get32(0x1000106c)==0x100064c5
        elif kind in ['bad_vfs','sbrk_reached_resident']:
            assert answer==32 and m.get32(0x100001a0)==0x1000aced
        elif kind=='reset_ok':
            assert answer==0x52543253 and words[7]==1 and words[6]==0x50a5001f
        else:
            assert answer==64 and words[7]==0 and m.regs[0x40002800]==0x40a5001f
        assert bytes(m.uc.mem_read(0x10005000,0x605c))==ram[0x5000:0xb05c]
        cases.append({'case':kind,'host_data':hex(answer),'witness_words':[hex(v)for v in words],
                      'real_rom_entries':dict(m.rom_entries),'nvm_programs':m.programs})
    report={'actual_oem_isr_and_thunk_executed':True,'cases_passed':len(cases),'resident_sha256':plan['resident_sha256'],
            'attach_sha256':manifest['attach']['sha256'],'reset_sha256':manifest['reset']['sha256'],
            'nvm_write':False,'app_immutable_bytes_preserved':0x605c,'hardware_reset_timing_verified':False,'cases':cases}
    a.output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k!='cases'},indent=2))


if __name__=='__main__':main()
