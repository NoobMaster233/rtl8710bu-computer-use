#!/usr/bin/env python3
"""Offline exercise of the one-reset guard. Never opens a USB context."""
from __future__ import annotations
import json
from pathlib import Path
from types import SimpleNamespace
import run_ram_trial as trial

OLD={'vid':'0bda','pid':'b711','busnum':1,'devnum':85}
DEVICE=bytes.fromhex('120100020000004084170800000201020301')
CONFIG=bytes.fromhex('0902200001010080320904000002ffffff000705820200020007050302000200')

class FakeDevice:
    def __init__(self,descriptor=DEVICE,config=CONFIG):
        self.descriptor,self.config=descriptor,config
        self.controls=[];self.resets=0
    def ctrl_transfer(self,bm,request,value,index,length,timeout):
        assert (bm,request,index,timeout)==(0x80,6,0,500)
        self.controls.append((value,length))
        return (self.descriptor if value==0x100 else self.config)[:length]
    def reset(self):self.resets+=1

def case(name,fake,identities=None,result=None,error=None,allow_reset=True,allow_known_zero_mps=False):
    result={} if result is None else result
    snapshots=[]
    source=iter(identities or [OLD]*8)
    trial.port_identity=lambda:next(source)
    caught=None
    try:
        trial.check_wire_and_reset_once(SimpleNamespace(dev=fake),OLD,result,
            lambda:snapshots.append(json.loads(json.dumps(result))),allow_reset=allow_reset,
            allow_known_zero_mps=allow_known_zero_mps)
    except (ValueError,RuntimeError) as exc:caught=type(exc).__name__+': '+str(exc)
    if error:
        assert caught and error in caught,(name,caught)
    else:assert caught is None,(name,caught)
    return result,{'case':name,'control_requests':fake.controls,'resets':fake.resets,
                   'error':caught,'evidence_snapshots':snapshots}

def main():
    reports=[]
    fake=FakeDevice();result,report=case('exact reviewed shape permits one reset',fake)
    assert fake.resets==1 and result['host_usb_reset_attempted'];reports.append(report)
    # This is a synthetic unexpected shape, not a reconstruction of the lost
    # real v3 Config. Its raw bytes must survive the guard's rejection.
    unexpected=bytearray(CONFIG);unexpected[20]=0x81;unexpected[27]=0x02
    fake=FakeDevice(config=bytes(unexpected))
    result,report=case('unexpected endpoints retained without reset',fake,error='Wire bulk endpoints differ')
    assert fake.resets==0 and result['wire_configuration']['hex']==unexpected.hex()
    assert any(s.get('wire_configuration',{}).get('hex')==unexpected.hex()for s in report['evidence_snapshots'])
    reports.append(report)
    descriptor=bytearray(DEVICE);descriptor[8:12]=bytes.fromhex('da0b11b7')
    fake=FakeDevice(descriptor=bytes(descriptor))
    result,report=case('old VID does not read Config or reset',fake)
    assert fake.resets==0 and fake.controls==[(0x100,18)];reports.append(report)
    fake=FakeDevice()
    result,report=case('changed old node blocks reset',fake,[OLD,OLD,OLD,None],error='Old node changed')
    assert fake.resets==0;reports.append(report)
    fake=FakeDevice()
    result,report=case('capture-only never resets matching geometry',fake,allow_reset=False)
    assert fake.resets==0 and result['wire_capture_only_completed'];reports.append(report)
    fake=FakeDevice(descriptor=b'bad')
    result,report=case('invalid Device retained before validator',fake,error='Invalid on-wire Device')
    assert fake.resets==0 and result['wire_device_descriptor']['hex']==b'bad'.hex();reports.append(report)
    fake=FakeDevice(config=trial.KNOWN_ZERO_MPS_CONFIG)
    result,report=case('explicit exact zero-MPS exception permits one reset',fake,allow_known_zero_mps=True)
    assert fake.resets==1 and result['known_zero_mps_diagnostic_exception'];reports.append(report)
    fake=FakeDevice(config=trial.KNOWN_ZERO_MPS_CONFIG)
    result,report=case('default guard still rejects exact zero-MPS shape',fake,error='Wire bulk endpoints differ')
    assert fake.resets==0;reports.append(report)
    altered=bytearray(trial.KNOWN_ZERO_MPS_CONFIG);altered[8]^=1
    fake=FakeDevice(config=bytes(altered))
    result,report=case('one-byte altered zero-MPS config is refused',fake,error='Wire bulk endpoints differ',allow_known_zero_mps=True)
    assert fake.resets==0;reports.append(report)
    fake=FakeDevice(descriptor=bytes(descriptor),config=trial.KNOWN_ZERO_MPS_CONFIG)
    result,report=case('zero-MPS exception cannot bypass actual Device VID',fake,allow_known_zero_mps=True)
    assert fake.resets==0 and fake.controls==[(0x100,18)];reports.append(report)
    # The same validator guards the actual post-reset node. A successful reset
    # call itself never authorizes transfers with zero-MPS descriptors.
    import check_bulk_trial
    assert check_bulk_trial.validate_wire_configuration is trial.validate_wire_configuration
    try:check_bulk_trial.validate_wire_configuration(trial.KNOWN_ZERO_MPS_CONFIG)
    except ValueError:pass
    else:raise AssertionError('Post-reset checker accepted zero-MPS geometry')
    # A status-transfer EIO is pending evidence, not recovery success. Require
    # a different, fresh OEM node and do not resend the eject during the gap.
    saved=(trial.port_identity,trial.usb_transport_ready,trial.FreshUsbContext,
           trial.DriverCD,trial.time.sleep)
    cd_identity={'vid':'0bda','pid':'1a2b','busnum':1,'devnum':88}
    new_identity={'vid':'0bda','pid':'b711','busnum':1,'devnum':89}
    changes=iter([cd_identity,None,new_identity]);actions=[]
    import check_rtl8710bu_watchdog as watchdog
    old_watchdog_identity=watchdog.port_identity
    class Context:
        backend=None
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def own_device(self,dev):return dev
    class CD:
        dev=object()
        def __init__(self,*args,**kwargs):pass
        def claim(self):actions.append('claim')
        def eject(self):
            actions.append('eject')
            raise trial.usb.core.USBError('mode-switch status EIO',errno=5)
        def close(self):
            assert self.switched,'A verified removed CD must not rebind a stale handle'
            actions.append('close');return []
    recovery={'_trigger':trial.time.monotonic(),'enumeration_events':[]}
    try:
        trial.port_identity=lambda:next(changes,new_identity)
        watchdog.port_identity=trial.port_identity
        trial.usb_transport_ready=lambda ident:(True,'fake-ready')
        trial.FreshUsbContext=Context;trial.DriverCD=CD;trial.time.sleep=lambda _:None
        recovered=trial.wait_recovered(OLD,trial.time.monotonic()+1,recovery,lambda:None)
    finally:
        (trial.port_identity,trial.usb_transport_ready,trial.FreshUsbContext,
         trial.DriverCD,trial.time.sleep)=saved
        watchdog.port_identity=old_watchdog_identity
    assert recovered==new_identity and actions==['claim','eject','close']
    assert recovery['cd_eject_expected_disconnect_error']['errno']==5 and recovery.get('standard_cd_eject_sent')
    reports.append({'case':'eject EIO waits for verified new OEM without another eject',
                    'actions':actions,'new_identity':recovered})
    fake=FakeDevice()
    result,report=case('second reset refused',fake,result={'host_usb_reset_attempted':True},error='Refusing second')
    assert fake.resets==0;reports.append(report)
    out=Path(__file__).with_name('host-wire-guard-emulated.json')
    out.write_text(json.dumps({'passed':True,'hardware_access':False,'cases':reports},indent=2)+'\n')
    print(f'{len(reports)} offline cases passed: {out}')

if __name__=='__main__':main()
