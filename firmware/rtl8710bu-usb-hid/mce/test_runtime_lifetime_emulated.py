#!/usr/bin/env python3
"""Actual v14 owner and ROM watchdog refresh; oscillator is explicitly modeled."""
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
if len(sys.argv)==1:sys.argv.append(str(HERE/'runtime-v14-owner-continuous'))
import test_runtime_owner_emulated as owner
assert owner.m.meta.get('continuous_owner') and owner.m.meta['variant']==14
cases=[]
def status(m):
    import struct
    return dict(zip('magic version feeds last_feed_tick observed_tick healthy_passes blocked_passes blocked_reason'.split(),
        struct.unpack('<8I',m.u.mem_read(m.symbols['mce_lifetime_status'],32))))
def poll(m,tick,args=(1,0,0,0),ipsr=0):
    m.put(owner.TICK,tick);m.call(m.symbols['mce_lifetime_poll'],args,ipsr=ipsr)
    return status(m)
m=owner.Model();m.startup();s=status(m)
assert s['feeds']==1 and s['last_feed_tick']==1000 and not s['blocked_reason']
assert any(a==0x40002800 and pc==0xe468 for a,size,v,pc in m.writes)
assert poll(m,1499)['feeds']==1 and poll(m,1500)['feeds']==2
cases.append({'case':'actual_ROM_refresh_from_integrated_owner_and500tick_cadence'})
feeds=status(m)['feeds']
for args,ipsr,reason in [((0,0,0,0),0,1),((1,1,0,0),0,2),((1,0,1,0),0,4),((1,0,0,0x200),0,8),((1,0,0,0),56,16)]:
    s=poll(m,2000,args,ipsr);assert s['feeds']==feeds and s['blocked_reason']==reason
cases.append({'case':'unready_error_STOP_bad_DMA_and_IRQ_cannot_refresh'})
m.put(0x40002800,0x50a5001f);s=poll(m,2500)
assert s['feeds']==feeds and s['blocked_reason']==32
m.put(0x40002800,0x56a500a0)
original=bytes(m.u.mem_read(0xe460,4));m.u.mem_write(0xe460,b'\0'*4)
s=poll(m,2500);assert s['feeds']==feeds and s['blocked_reason']==64
m.u.mem_write(0xe460,original)
cases.append({'case':'wrong_watchdog_configuration_or_actual_ROM_fingerprint_fails_closed'})
assert poll(m,0xffffff00)['feeds']==feeds+1
assert poll(m,0x000000f3)['feeds']==feeds+1
assert poll(m,0x000000f4)['feeds']==feeds+2
cases.append({'case':'unsigned_tick_wrap_preserves500tick_cadence'})
for tick in range(1000,61000,500):poll(m,tick)
assert status(m)['feeds']>=120 and not status(m)['blocked_reason']
cases.append({'case':'60seconds_of_explicit_tick_progress_uses_real_refresh_instructions_oscillator_modeled'})
m=owner.Model();m.run_task([b'LIFE',b'DONE'],extra_delays=8)
assert m.sent[-1]==b'DONE' and len(m.sent[-2])==36 and m.sent[-2][:4]==b'LIFE'
s=status(m);assert m.witness()['stop_requested']==2 and m.get(0x40002800)==0x50a5001f
assert s['blocked_reason']&4 and s['feeds']==1
cases.append({'case':'actual_USB_DONE_stops_refresh_and_arms_verified_short_watchdog'})
m=owner.Model();m.extra_dma_status=0x200;m.startup()
assert m.witness()['dma_errors']&0x200 and status(m)['blocked_reason']&8
assert status(m)['feeds']==1 # one healthy pass before the injected DMA fault
f=owner.Model(config=False);f.startup();assert status(f)['feeds']==0
cases.append({'case':'actual_DMA_error_and_uncommitted_config_do_not_sustain_firmware'})
record={'passed':True,'case_count':len(cases),'cases':cases,'payload_sha256':m.meta['sha256'],
    'actual_owner_and_ROM_instructions':True,'physical_watchdog_timing_verified':False,
    'RF_DHCP_USB_and_scheduler_explicitly_modeled':True}
(owner.BUILD/'lifetime-emulation-result.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({k:v for k,v in record.items()if k!='cases'},indent=2))
