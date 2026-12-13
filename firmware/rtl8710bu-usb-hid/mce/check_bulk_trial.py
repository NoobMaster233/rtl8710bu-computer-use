#!/usr/bin/env python3
"""Root-run checker for an already armed RAM trial. No installation or input.

Requires1784:0008 on the pinned port with the iNIC bulk shape and a valid private
runtime witness. Does not change factory.find_pinned or send arbitrary EP0.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
from usb_geometry import validate_wire_configuration

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
STAT_FIELDS=('phase error loops host_packets device_packets commands unknown_commands '
             'usoc_cr dma_status libc_break dma_irq_mask task_handle irq_ipsr foreground_ipsr task_ipsr').split()

def exchange_record(payload,answer,private=False,repeated=False):
    if private:
        return {'out_command':'PRV2','out_bytes':len(payload),'private_payload_redacted':True,
                'in':answer.hex() if answer==b'PNOK' else None,'in_bytes':len(answer)}
    return {'out':payload.hex() if not repeated else None,'in':answer.hex()}

def write_short_packet_framed(dev,endpoint,payload,max_packet):
    """Terminate this private diagnostic request even at a full-packet boundary.

    A successful multiple-of-MPS OUT does not itself include a short packet.
    The following explicit zero-length OUT supplies that delimiter. This is a
    host-side diagnostic framing rule, not a change to standard MCE commands.
    """
    if max_packet not in (64,512) or not payload:
        raise ValueError('Expected nonempty payload and a legal pinned bulk packet size')
    if dev.write(endpoint,payload,timeout=500)!=len(payload):
        raise RuntimeError('Short host command write')
    if len(payload)%max_packet==0:
        if dev.write(endpoint,b'',timeout=500)!=0:
            raise RuntimeError('Zero-length OUT terminator was not accepted')
        return True
    return False

def decode_stat(data:bytes,*,expected_irq_ipsr=56,allow_zero_libc=False)->dict:
    if expected_irq_ipsr not in(0,56):raise ValueError('Unknown startup context')
    if allow_zero_libc and expected_irq_ipsr!=0:raise ValueError('Lazy libc state is only admitted for autonomous startup')
    if len(data)!=64 or data[:4]!=b'MCES':
        raise ValueError('Reply is not the64-byte probe witness')
    result=dict(zip(STAT_FIELDS,struct.unpack('<15I',data[4:])))
    if result['phase']!=4 or result['error'] or result['irq_ipsr']!=expected_irq_ipsr or result['foreground_ipsr'] or result['task_ipsr']:
        raise ValueError('Probe did not reach expected IRQ→thread→task state')
    if result['dma_irq_mask']!=0 or not result['task_handle'] or not result['loops']:
        raise ValueError('Probe DMA mask/task witness mismatch')
    limit=0x10020000 if allow_zero_libc else 0x10030000
    if not ((allow_zero_libc and result['libc_break']==0)or 0x10016550<=result['libc_break']<limit):
        raise ValueError('Probe libc break escaped reserved range')
    return result

def decode_wifi(data):
    if len(data)!=64 or data[:4]!=b'WIFS':raise ValueError('Not the bounded scan status reply')
    keys=('magic version stage error progress count scan_complete denied_nvm h2c_commands h2c_denied '
          'last_h2c last_h2c_length plugin_result service_loops native_heap_free').split()
    result=dict(zip(keys,struct.unpack('<15I',data[4:])))
    if result['plugin_result']:raise RuntimeError('Frozen scan constructor rejected: '+hex(result['plugin_result']))
    if (result['magic'],result['version'])!=(0x31535752,1) or result['count']>16:
        raise RuntimeError('Invalid scan status identity/count')
    if result['error'] or result['denied_nvm'] or result['h2c_denied'] or result['stage']>=0xe000:
        raise RuntimeError('Combined scan reported an error or denied operation')
    return result

def run(args,result,save=None)->None:
    import usb.core
    import usb.util
    from rtl8710bu_usb_context import FreshUsbContext
    with FreshUsbContext(args.port) as context:
        ident=context.identity()
        if not ident or (ident['vid'],ident['pid'])!=('1784','0008'):
            raise RuntimeError('Pinned port is not the armed1784:0008 trial')
        if args.devnum is not None and ident['devnum']!=args.devnum:
            raise RuntimeError('USB devnum changed before check')
        result['identity']=ident
        dev=context.own_device(usb.core.find(idVendor=0x1784,idProduct=0x0008,
                    bus=ident['busnum'],address=ident['devnum'],backend=context.backend))
        if dev is None or context.identity()!=ident:
            raise RuntimeError('Cannot pin exact fresh USB node')
        dev._ctx.managed_open()
        device=bytes(dev.ctrl_transfer(0x80,6,0x0100,0,18,timeout=500))
        result['wire_device_descriptor']={'hex':device.hex()}
        if save:save()
        if len(device)!=18 or device[:2]!=b'\x12\x01' or struct.unpack_from('<HH',device,8)!=(0x1784,0x0008):
            raise RuntimeError('Actual new-node Device identity mismatch')
        header=bytes(dev.ctrl_transfer(0x80,6,0x0200,0,9,timeout=500))
        result['wire_configuration_header']={'hex':header.hex()}
        if save:save()
        if len(header)!=9 or header[:2]!=b'\x09\x02':raise RuntimeError('Actual new-node Config header mismatch')
        length=int.from_bytes(header[2:4],'little')
        if not 9<=length<=256:raise RuntimeError('Actual new-node Config length exceeds bound')
        config=bytes(dev.ctrl_transfer(0x80,6,0x0200,0,length,timeout=500))
        result['wire_configuration']={'hex':config.hex()}
        if save:save()
        # Both actual and cached descriptors must independently satisfy legal
        # USB geometry; the pre-reset zero-MPS exception never applies here.
        validate_wire_configuration(config)
        cfg=dev.get_active_configuration()
        if cfg.bNumInterfaces!=1:raise RuntimeError('Trial requires one interface')
        intf=cfg[(0,0)]
        if (intf.bInterfaceClass,intf.bInterfaceSubClass,intf.bInterfaceProtocol)!=(0xff,0xff,0xff):
            raise RuntimeError('Interface is not expectedFF/FF/FF iNIC shape')
        endpoints=list(intf)
        if len(endpoints)!=2 or any((e.bmAttributes&3)!=2 for e in endpoints):
            raise RuntimeError('Requires exactly two actual bulk endpoints')
        incoming=[e for e in endpoints if e.bEndpointAddress&0x80]
        outgoing=[e for e in endpoints if not e.bEndpointAddress&0x80]
        if len(incoming)!=1 or len(outgoing)!=1:raise RuntimeError('Bulk direction mismatch')
        ep_in,ep_out=incoming[0],outgoing[0]
        if (ep_in.bEndpointAddress,ep_out.bEndpointAddress)!=(0x82,0x03):
            raise RuntimeError('Endpoints differ from reviewed0x82/0x03 iNIC shape')
        if ep_in.wMaxPacketSize not in (64,512) or ep_out.wMaxPacketSize not in (64,512):
            raise RuntimeError('Unexpected bulk packet size')
        result['endpoints']=[{'address':e.bEndpointAddress,'attributes':e.bmAttributes,
                              'max_packet':e.wMaxPacketSize,'interval':e.bInterval} for e in endpoints]
        detached=False;claimed=False
        try:
            if dev.is_kernel_driver_active(0):dev.detach_kernel_driver(0);detached=True
            usb.util.claim_interface(dev,0);claimed=True
            if context.identity()!=ident:raise RuntimeError('Device changed during claim')
            started=time.monotonic()
            def exchange(payload:bytes,expected:bytes|None=None,stat=False,private=False)->bytes:
                if time.monotonic()-started>args.deadline:raise RuntimeError('Checker deadline reached')
                if context.identity()!=ident:raise RuntimeError('Trial disappeared or re-enumerated')
                result['active_exchange']={'out_bytes':len(payload),'out_prefix_hex':payload[:4].hex(),'phase':'out_write'}
                if save:save()
                if write_short_packet_framed(dev,ep_out.bEndpointAddress,payload,ep_out.wMaxPacketSize):
                    result.setdefault('out_zero_length_terminators',[]).append({'payload_bytes':len(payload)})
                result['active_exchange']['phase']='in_read'
                if save:save()
                limit=64 if stat else max(64,len(expected or b''))
                # Retain old Linux-driver startup replies in evidence. Read STAT
                # with exact64-byte capacity so full-speed64-byte packets end.
                answer=b''
                for attempt in range(8 if stat else 1):
                    # WPA key derivation can run on a higher-priority SDK
                    # worker. The finite network trial permits its response
                    # latency while retaining the absolute12s host deadline
                    # and independent20s device WDG. No repeated OUT command.
                    timeout=500
                    if getattr(args,'network_bank_b',False):
                        timeout=min(5000,max(1,int((args.deadline-(time.monotonic()-started))*1000)))
                    result['active_exchange']['in_timeout_ms']=timeout
                    if save:save()
                    answer=bytes(dev.read(ep_in.bEndpointAddress,limit,timeout=timeout))
                    result['frames'].append(exchange_record(payload,answer,private=private,repeated=bool(attempt)))
                    if not stat or answer[:4]==b'MCES':break
                if stat:decode_stat(answer)
                if expected is not None and answer!=expected:
                    if private:raise RuntimeError('Private provisioning reply mismatch; payload/reply redacted')
                    raise RuntimeError(f'Reply mismatch:{answer.hex()} expected:{expected.hex()}')
                result['active_exchange']['phase']='complete'
                return answer
            result['initial_stat']=decode_stat(exchange(b'STAT',stat=True))
            # Kernel mceusb may have changed timeout/sensor before detachment.
            # Set these documented device-local parameters explicitly first.
            for command,reply in (('ff22','ff2201'),('9f16','9f160001'),
                ('9f060000','9f060000'),('9f07','9f060000'),('9f13','9f0800'),
                ('9f0c07d0','9f0c07d0'),('9f0d','9f0c07d0'),
                ('9f1401','9f1401'),('9f15','9f1401'),('ff0b','ff0b01000200')):
                exchange(bytes.fromhex(command),bytes.fromhex(reply))
            echo=b'ECHO'+b'RTL8710BU-MCE-RAM-TRANSPORT\0'+bytes(range(64))
            exchange(echo,echo)
            # Printable test data excludes every raw-IR lead byte0x80..0x9E.
            # Keep the transport check incapable of supplying IR samples even
            # if an unexpected host driver reads leftover diagnostic bytes.
            echo511=b'ECHO'+bytes(33+n%94 for n in range(507))
            exchange(echo511,echo511)
            result['echo511_sha256']=hashlib.sha256(echo511).hexdigest()
            if getattr(args,'network_bank_b',False):
                from network_trial import run_network_check
                run_network_check(exchange,result,args,started,save)
            elif getattr(args,'scan_after_inic',False):
                previous_loops=None
                while time.monotonic()-started<args.deadline-1:
                    wifi=decode_wifi(exchange(b'WIFI'))
                    result.setdefault('wifi_samples',[]).append(wifi)
                    if save:save()
                    if wifi['stage']==6 and wifi['scan_complete']==1:
                        if previous_loops is not None and wifi['service_loops']>previous_loops:break
                        previous_loops=wifi['service_loops']
                    time.sleep(0.1)
                else:raise RuntimeError('Combined scan did not complete while the USB one-tick service advanced')
                items=[]
                for index in range(wifi['count']):
                    command=f'AP{index:02d}'.encode();raw=exchange(command)
                    if len(raw)!=52 or raw[:4]!=command or raw[36]>32:raise RuntimeError('Invalid bounded AP record')
                    items.append({'ssid_hex':raw[4:4+raw[36]].hex(),'bssid':raw[37:43].hex(':'),
                                  'channel':raw[43],'rssi':struct.unpack_from('<h',raw,44)[0],
                                  'security':struct.unpack_from('<I',raw,48)[0]})
                result['wifi']={**wifi,'items':items,'RF_reception_verified':bool(items)}
                if getattr(args,'late_reset_probe',False):
                    raw=exchange(b'MCLR')
                    if len(raw)!=64 or raw[:4]!=b'MCLR':raise RuntimeError('Late reset diagnostic rejected or malformed')
                    words=struct.unpack('<8I',raw[4:36]);names=('FW_before FW_after wait_ticks pulse_gap_us MAC_CR_after RCR_after WDG reset_pulse_performed').split()
                    result['late_reset_snapshot']={k:hex(v) for k,v in zip(names,words)}
                    result['late_reset_snapshot']['firmware_ready_after']=(words[1]&0xc0)==0xc0
                    if save:save()
                if getattr(args,'power_snapshot',False):
                    raw=exchange(b'MACS')
                    if len(raw)!=64 or raw[:4]!=b'MACS':raise RuntimeError('Invalid completed-scan MAC snapshot')
                    names=('isolation_before isolation_after isolation_changed live_isolation live_function live_APS '
                           'live_AFE live_WL_status live_FWDL live_CR live_RCR live_interrupt_mask live_interrupt_status '
                           'live_RX_descriptor live_RX_index').split()
                    result['mac_snapshot']={k:hex(v) for k,v in zip(names,struct.unpack('<15I',raw[4:]))}
                    if save:save()
                if getattr(args,'large_out_buffer',False):
                    raw=exchange(b'SYSS')
                    if len(raw)!=64 or raw[:4]!=b'SYSS':raise RuntimeError('Invalid bounded system snapshot')
                    names=('PEON_PWR PON_ISO SOC_FUNC HCI_FUNC CLK_CTRL PERI_CLK0 HCI_CLK0 COM_CLK1 '
                           'SOC_CTRL SYSCFG0 SYSCFG1 CHIP_CFG USOC_CR USOC_RESET MAC_APS').split()
                    result['system_snapshot']={k:hex(v) for k,v in zip(names,struct.unpack('<15I',raw[4:]))}
                    if save:save()
            # Retain the complete negative boundary test after the independent
            # scan snapshots so a transport fault cannot erase radio evidence.
            exchange(b'ECHO'+bytes(33+n%94 for n in range(508)),b'ERNG')
            result['final_stat']=decode_stat(exchange(b'STAT',stat=True))
            if args.finish:
                exchange(b'DONE',b'DONE');result['short_watchdog_requested']=True
            result['elapsed_seconds']=round(time.monotonic()-started,6)
            result['passed']=True
        finally:
            if claimed:
                try:usb.util.release_interface(dev,0)
                except usb.core.USBError:pass
            # Keep mceusb detached until the watchdog returns the OEM identity.
            # Diagnostic ECHO bytes must never enter a reattached IR decoder.
            # Root restores only the original CD/Wi-Fi driver after re-enumeration.
            result['mce_kernel_driver_left_detached']=detached

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port',default='1-5')
    p.add_argument('--devnum',type=int)
    p.add_argument('--deadline',type=float,default=10.0)
    p.add_argument('--finish',action='store_true',help='After checks, DONE→short watchdog')
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    if not 1.0<=args.deadline<=12.0:p.error('deadline must be1..12seconds within20s trial')
    result={'passed':False,'input_samples_sent':False,'frames':[],'port':args.port}
    try:run(args,result)
    except Exception as error:result['error']=type(error).__name__+': '+str(error)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result.get('passed') else 1)

if __name__=='__main__':main()
