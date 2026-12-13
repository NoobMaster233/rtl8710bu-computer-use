#!/usr/bin/env python3
"""Native decoder regression for neutral input after MCE end-of-stream.

Runs pinned Microsoft instructions offline with the existing kernel-call models.
No USB, network, registry writes, driver replacement or input dispatch.
"""
from pathlib import Path
import json
import struct

HERE=Path(__file__).resolve().parent


def harness(name,split):
    path=HERE/name
    space={'__file__':str(path),'__name__':'_release_sequence_model_'}
    exec(compile(path.read_text().split(split)[0],str(path),'exec'),space)
    return space


timing=harness('test_windows_mcir_timing.py','cases = []')
actual,configure,encode,lib,u,ring,get32=(timing[k]for k in ('actual','configure','encode','lib','u','RING','get32'))


def reports():
    return [struct.unpack('<QQII',u.mem_read(ring+0x18+at,24))
            for at in range(0,get32(ring+0x2018),24)]


def emit(body,end=True):
    _,samples=encode('keyboard',body,333)
    for sample in samples:actual(0x1c000485c,sample)
    if end:
        # IrClassDecodeRlc calls ProcessRLCPiece(0), then DecoderReset for
        # every configured decoder when the received end-of-stream flag is1.
        actual(0x1c000485c,0)
        actual(0x1c00040f8)
    return reports()


def checksum(data):
    check,position=0,3
    for bit in range(32):
        if not ((0xe0ffffff>>bit)&1):continue
        if (data>>bit)&1:check^=position
        if position<31:
            position+=1
            if not position&(position-1):position+=1
    return data|(check<<24)


neutral=checksum(1<<29)
configure('keyboard')
pressed=emit(lib.mce_keyboard_body2(2,0,0))
old=emit(0)
candidate=emit(neutral)
assert len(pressed)==1 and len(old)==1 and len(candidate)==2
assert candidate[-1][:3]==(6,neutral,32)
hid=harness('test_windows_hid_translation.py','cases, rejected = [], []')
report,_=hid['actual']('keyboard',neutral)
assert report==bytes((5,0,0,0)),report.hex()
# Contrast a continuous stream: zero is delivered before the explicit reset.
configure('keyboard');emit(lib.mce_keyboard_body2(2,0,0),end=False)
continuous=emit(0,end=False)
assert len(continuous)==2 and continuous[-1][1]==0
result={
    'result':'pass','native_instruction_model':True,'hardware_changed':False,
    'cause':'End-of-stream DecoderReset clears the previous code to0 while AllowSimultaneousKeys retains active state; Keypress suppresses the following all-zero code as equal.',
    'old_zero_release_reports_added':len(old)-len(pressed),
    'candidate_neutral_body':hex(neutral),'candidate_reports_added':len(candidate)-len(old),
    'candidate_actual_HID_report':report.hex(),
    'continuous_zero_release_reports_added':1,
    'native_functions':['ProcessRLCPiece','DecoderReset','Keypress','HidIrReadCompletion','IsCheckSumValid'],
    'candidate_semantics':'DataMask00FFFFFF removes marker bit29; five Hamming bits are recomputed from the full E0FFFFFF word mask.'}
(HERE/'windows-neutral-release-sequence.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
