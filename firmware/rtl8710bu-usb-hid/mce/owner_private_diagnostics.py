"""Scalar-only post-reset owner diagnostics. Never serialize private RAM bytes."""
import hashlib
import hmac
import json
from pathlib import Path
import struct
import subprocess
import tempfile
HERE=Path(__file__).resolve().parent
BUSINESS=HERE.parents[2]/'firmware/rtl8710bu-wifi-hid'
FIELDS={
 'control_active':('control', 'offsetof(rwk_mce_control,control.active)',4),
 'control_held':('control','offsetof(rwk_mce_control,control.held)',4),
 'control_expires':('control','offsetof(rwk_mce_control,control.expires)',4),
 'control_sequence':('control','offsetof(rwk_mce_control,control.sequence)',8),
 'input_session':('control','offsetof(rwk_mce_control,input_session)',1),
 'initialized':('control','offsetof(rwk_mce_control,initialized)',1),
 'generator_boot':('generator','offsetof(__typeof__(generator),boot)',8),
 'generator_session':('generator','offsetof(__typeof__(generator),session)',8),
 'generator_state':('generator','offsetof(__typeof__(generator),state)',4),
 'generator_have_last':('generator','offsetof(__typeof__(generator),have_last)',4),
 'master_key':('control','offsetof(rwk_mce_control,control.master)',32),
 'generator_key':('generator','offsetof(__typeof__(generator),key)',32),
 'generator_last_nonce':('generator','offsetof(__typeof__(generator),last_nonce)',16),
 'control_nonce':('control','offsetof(rwk_mce_control,control.nonce)',16),
 'nonce_lock':('nonce_lock','0',1),
}
def layout(meta):
    # Ask the ARM compiler for the actual C offsets. This does not link or
    # change the frozen running image, nor execute any target operation.
    code='#include <stddef.h>\n#include "mce_control.h"\n#include "'+str(BUSINESS/'src/nonce_counter.c')+'"\n'
    code+='__attribute__((used,section(".rodata.diaglayout"))) const uint32_t diaglayout[]={'+','.join(v[1]for v in FIELDS.values())+'};\n'
    with tempfile.TemporaryDirectory()as directory:
        tmp=Path(directory);(tmp/'layout.c').write_text(code)
        subprocess.run(['arm-none-eabi-gcc','-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-Os',
            '-I'+str(BUSINESS/'include'),'-I'+str(HERE),'-c',str(tmp/'layout.c'),'-o',str(tmp/'layout.o')],check=True,capture_output=True)
        subprocess.run(['arm-none-eabi-objcopy','-j','.rodata.diaglayout','-O','binary',str(tmp/'layout.o'),str(tmp/'layout.bin')],check=True,capture_output=True)
        offsets=struct.unpack('<'+str(len(FIELDS))+'I',(tmp/'layout.bin').read_bytes())
    result={name:(int(meta['symbols'][symbol],0)+offset-0x10032000,size)for (name,(symbol,_,size)),offset in zip(FIELDS.items(),offsets)}
    if any(not 0<=at<at+size<=0x8000 for at,size in result.values()):raise RuntimeError('Diagnostic layout outside backed-up owner RAM')
    return result
def decode(residue,meta,fields,blob):
    if len(residue)!=0x8000:raise RuntimeError('Full owner residue required in memory only')
    def raw(name):
        at,size=fields[name];return residue[at:at+size]
    result={name:int.from_bytes(raw(name),'little')for name in fields if fields[name][1]in(1,4,8)}
    key=blob[16:48];tag=blob[48:64]
    result['master_key_matches_committed_config']=hmac.compare_digest(raw('master_key'),key)
    result['generator_key_matches_committed_config']=hmac.compare_digest(raw('generator_key'),key)
    nonce=hmac.new(key,b'RWK1/HELLO/nonce-counter/v1'+tag+struct.pack('>QQ',result['generator_boot'],result['generator_session']),hashlib.sha256).digest()[:16]
    result['generator_nonce_matches_current_counter']=hmac.compare_digest(raw('generator_last_nonce'),nonce)
    result['control_nonce_matches_current_counter']=hmac.compare_digest(raw('control_nonce'),nonce)
    if 'mce_lifetime_status'in meta['symbols']:
        at=int(meta['symbols']['mce_lifetime_status'],0)-0x10032000
        result['lifetime']=dict(zip('magic version feeds last_feed_tick observed_tick healthy_passes blocked_passes blocked_reason'.split(),struct.unpack_from('<8I',residue,at)))
    return result

def sie_layout(meta):
    """Ask the ARM compiler for the candidate's three public scalar offsets."""
    if not meta.get('sie64_wake_probe'):raise ValueError('No SIE scalar witness in this image')
    names=('sie64_before','sie64_after','sie64_after_rerun')
    code='#include <stddef.h>\n#include "'+str(HERE/'runtime_probe.c')+'"\n'
    code+='__attribute__((used,section(".rodata.sielayout"))) const uint32_t sielayout[]={'+','.join('offsetof(struct probe_witness,'+n+')'for n in names)+'};\n'
    flags=[x for x in meta['build_command']if x.startswith(('-DMCE_','-I'))]
    with tempfile.TemporaryDirectory()as directory:
        tmp=Path(directory);(tmp/'layout.c').write_text(code)
        subprocess.run(['arm-none-eabi-gcc','-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only','-Os',
            *flags,'-c',str(tmp/'layout.c'),'-o',str(tmp/'layout.o')],check=True,capture_output=True)
        subprocess.run(['arm-none-eabi-objcopy','-j','.rodata.sielayout','-O','binary',str(tmp/'layout.o'),str(tmp/'layout.bin')],check=True,capture_output=True)
        offsets=struct.unpack('<3I',(tmp/'layout.bin').read_bytes())
    base=int(meta['witness'],0)-0x10032000
    result={name:base+offset for name,offset in zip(names,offsets)}
    if any(not 0<=offset<=0x8000-4 for offset in result.values()):raise RuntimeError('SIE scalar witness outside parent')
    return result
