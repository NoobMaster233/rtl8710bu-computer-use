"""Finite owner-network commands with exclusive USB capture, never OS delivery."""
import ctypes as C
import hashlib
import hmac
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from network_trial import decode_network,ping_private_address
from check_bulk_trial import decode_stat,write_short_packet_framed
from usb_geometry import validate_wire_configuration

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'firmware/rtl8710bu-wifi-hid/tools'))
from rwkctl import Client,frame,MOUSE,KEYBOARD,RELEASE,STATUS
BOOT_NAMES='magic version phase error boot_slot boot_capacity nonce_ready queues_ready published rpc_requests rpc_results input_packets release_pending queue_high_water'.split()
def decode_lifetime(data):
    if len(data)!=36 or data[:4]!=b'LIFE':raise RuntimeError('Invalid owner lifetime status')
    value=dict(zip('magic version feeds last_feed_tick observed_tick healthy_passes blocked_passes blocked_reason'.split(),struct.unpack('<8I',data[4:])))
    if (value['magic'],value['version'])!=(0x3146494c,1) or value['blocked_reason'] or not value['feeds'] or ((value['observed_tick']-value['last_feed_tick'])&0xffffffff)>=1000:
        raise RuntimeError('Owner watchdog refresh is not healthy')
    return value
def decode_boot(data):
    if len(data)!=60 or data[:4]!=b'BOOT':raise RuntimeError('Invalid owner boot status reply')
    j=dict(zip(BOOT_NAMES,struct.unpack('<14I',data[4:])))
    if (j['magic'],j['version'],j['phase'],j['error'],j['boot_capacity'],j['nonce_ready'],j['queues_ready'],j['published'])!=(0x31534f42,1,3,0,496,1,1,1):
        raise RuntimeError('Durable device owner did not become ready')
    return j
class CaptureClient(Client):
    def exchange(self,request,*args):
        sent=time.monotonic();offset=self.offset
        answer=super().exchange(request,*args);received=time.monotonic()
        self.last_request=bytes(request);self.last_reply=bytes(answer)
        tick=struct.unpack_from('<I',answer,32)[0]
        self.last_clock_sample={'device_tick':tick,'roundtrip_ms':round((received-sent)*1000,3),
            'offset_change_ms':((tick-int(received*1000)-offset+0x80000000)&0xffffffff)-0x80000000,
            'deadline_margin_ms':((struct.unpack_from('<I',request,32)[0]-tick+0x80000000)&0xffffffff)-0x80000000}
        return answer
def check_captured_packets(packets):
    lib=C.CDLL(str(HERE/'runtime-v12-owner-offline/linux-oracle.so'))
    lib.owner_oracle_feed.argtypes=[C.c_void_p,C.c_size_t];lib.owner_oracle_metric.argtypes=[C.c_uint]
    lib.owner_oracle_reset();saw_motion=False;saw_f12=False;saw_shift=False;raw=0
    for packet in packets:
        if packet and 0x80<=packet[0]<=0x9e:
            raw+=1;lib.owner_oracle_feed(packet,len(packet))
            values=[lib.owner_oracle_metric(i)for i in range(6)]
            saw_motion|=values[:2]==[3,-2];saw_f12|=bool(values[5]);saw_shift|=bool(values[2])
    final=[lib.owner_oracle_metric(i)for i in range(6)]
    result={'raw_USB_packets':raw,'saw_exact_first_motion':saw_motion,'saw_F12_press':saw_f12,
        'saw_Shift_press':saw_shift,'final_dx_dy':final[:2],'final_Shift_F12':[final[2],final[5]],
        'decode_errors':final[3],'decoded_frames':final[4],'OS_input_verified':False}
    result['verified']=bool(raw and saw_motion and saw_f12 and saw_shift and final[:2]==[0,0] and final[2]==final[3]==final[5]==0)
    return result
def run(args,result,save):
    import usb.core
    import usb.util
    from rtl8710bu_usb_context import FreshUsbContext
    # Build only the already-reviewed original Linux parser/decoder, no input
    # injection library. It examines captured bytes in this process alone.
    subprocess.run(['cc','-std=gnu11','-O1','-g','-shared','-fPIC','-fsanitize=undefined',
        '-I'+str(HERE),str(HERE/'owner_linux_oracle.c'),str(HERE/'mce_codec.c'),
        '-o',str(HERE/'runtime-v12-owner-offline/linux-oracle.so')],check=True,capture_output=True)
    with FreshUsbContext(args.port)as context:
        ident=context.identity()
        if not ident or (ident['vid'],ident['pid'])!=('1784','0008') or ident['devnum']!=args.devnum:raise RuntimeError('Pinned owner MCE node changed')
        dev=context.own_device(usb.core.find(idVendor=0x1784,idProduct=0x0008,bus=ident['busnum'],address=ident['devnum'],backend=context.backend))
        if dev is None or context.identity()!=ident:raise RuntimeError('Cannot open exact new MCE context')
        dev._ctx.managed_open();header=bytes(dev.ctrl_transfer(0x80,6,0x0200,0,9,timeout=500))
        if len(header)!=9 or not 9<=int.from_bytes(header[2:4],'little')<=256:raise RuntimeError('Invalid on-wire config header')
        config=bytes(dev.ctrl_transfer(0x80,6,0x0200,0,int.from_bytes(header[2:4],'little'),timeout=500))
        validate_wire_configuration(config);result['wire_configuration_hex']=config.hex();cfg=dev.get_active_configuration();intf=cfg[(0,0)]
        if cfg.bNumInterfaces!=1 or (intf.bInterfaceClass,intf.bInterfaceSubClass,intf.bInterfaceProtocol)!=(255,255,255):raise RuntimeError('Wrong owner USB profile')
        endpoints=list(intf)
        if len(endpoints)!=2 or {(e.bEndpointAddress,e.bmAttributes&3)for e in endpoints}!={(0x82,2),(0x03,2)}:raise RuntimeError('Wrong exact bulk directions')
        ep_in=next(e for e in endpoints if e.bEndpointAddress==0x82);ep_out=next(e for e in endpoints if e.bEndpointAddress==3)
        if any(e.wMaxPacketSize not in(64,512)for e in endpoints):raise RuntimeError('Illegal wire packet size')
        claimed=False;worker=None;stop=threading.Event();packets=[];capture_errors=[];client=None
        try:
            if dev.is_kernel_driver_active(0):dev.detach_kernel_driver(0)
            usb.util.claim_interface(dev,0);claimed=True;started=time.monotonic()
            if getattr(args,'verify_remote_wake',False):
                from check_sie_wake_option import device_status,wake_feature
                if config[7]!=0xa0:raise RuntimeError('Autonomous wake image did not expose attributesA0')
                original=device_status(dev)
                try:
                    wake_feature(dev,True);enabled=device_status(dev)
                    wake_feature(dev,False);disabled=device_status(dev)
                    result['standard_remote_wake_feature_verified']=(enabled==bytes((original[0]|2,original[1]))and disabled==bytes((original[0]&~2,original[1])))
                    if not result['standard_remote_wake_feature_verified']:raise RuntimeError('Autonomous wake feature status differs')
                finally:
                    wake_feature(dev,bool(original[0]&2))
                    result['remote_wake_feature_original_restored']=device_status(dev)==original;save()
                    if not result['remote_wake_feature_original_restored']:raise RuntimeError('Wake feature original state differs')
            def exchange(payload,expected=None):
                if time.monotonic()-started>args.deadline or context.identity()!=ident:raise RuntimeError('Finite USB owner deadline/node changed')
                result['active_USB_exchange']={'out':payload[:4].hex(),'stage':'write'};save()
                write_short_packet_framed(dev,3,payload,ep_out.wMaxPacketSize)
                for _ in range(8 if payload==b'STAT' else 1):
                    result['active_USB_exchange']['stage']='read';save()
                    answer=bytes(dev.read(0x82,max(64,len(expected or b'')),timeout=min(5000,max(1,int((args.deadline-(time.monotonic()-started))*1000)))))
                    result.setdefault('frames',[]).append({'out':payload.hex(),'in':answer.hex()});save()
                    if payload!=b'STAT' or answer[:4]==b'MCES':break
                if expected is not None and answer!=expected:raise RuntimeError('Owner USB diagnostic response mismatch')
                result['active_USB_exchange']['stage']='complete';save()
                return answer
            first=exchange(b'STAT')
            # Auto-provisioning starts the higher-priority WPA worker before
            # the host attaches. Its first USB pass may answer while the loop
            # count is still0. Require progress on a second bounded query;
            # retain all the normal phase/IPSR/DMA/status guards.
            if len(first)==64 and first[:4]==b'MCES' and struct.unpack_from('<I',first,12)[0]==0:
                time.sleep(.01);first=exchange(b'STAT')
            result['initial_stat']=decode_stat(first,expected_irq_ipsr=0 if getattr(args,'autostart',False)else 56,
                allow_zero_libc=getattr(args,'autostart',False))
            for out,reply in [('ff22','ff2201'),('9f16','9f160001'),('9f060000','9f060000'),('9f07','9f060000'),
                              ('9f13','9f0800'),('9f0c07d0','9f0c07d0'),('9f0d','9f0c07d0'),('9f1401','9f1401'),('9f15','9f1401'),('ff0b','ff0b01000200')]:
                exchange(bytes.fromhex(out),bytes.fromhex(reply))
            for n in(96,511):
                echo=b'ECHO'+bytes(33+i%94 for i in range(n-4));exchange(echo,echo)
            boot=decode_boot(exchange(b'BOOT'));result['boot']=boot
            allowed_boots=getattr(args,'expected_boot_range',None)
            if allowed_boots is not None:
                if not allowed_boots[0]<=boot['boot_slot']+1<=allowed_boots[1]:raise RuntimeError('Autonomous boot outside admitted fresh-page range')
                args.boot_number=boot['boot_slot']+1;result['boot_number']=args.boot_number
            if boot['boot_slot']!=args.boot_number-1:raise RuntimeError('Device consumed a different durable boot page')
            exchange(b'PRV2',b'ELOC') # USB cannot replace the persisted owner key/config
            network={'samples':[],'association_verified':False,'DHCP_verified':False,'private_config_source':True};result['network']=network
            while time.monotonic()-started<min(12.,args.deadline-4):
                health=decode_network(exchange(b'NETS'));network['samples'].append(health);network['health']=health;save()
                if health['denied_nvm'] or health['h2c_denied'] or health['state']>=0xe000:raise RuntimeError('Owner-network reported an unreviewed/failed operation')
                if health['state']==5 and health['ip']!='0.0.0.0':
                    if (health['config_source'],health['nonce_ready'],health['input_backend_ready'])!=(3,1,1):raise RuntimeError('Persistent config/nonce/backend health mismatch')
                    network.update(association_verified=True,DHCP_verified=True);break
                time.sleep(.1)
            else:raise RuntimeError('Owner network association/DHCP finite deadline')
            network['LAN_ping']=ping_private_address(health['ip']);save()
            if not network['LAN_ping']['verified']:raise RuntimeError('Actual LAN ICMP did not return')
            # Input capture is the only USB reader from this point until join.
            # USB driver remains detached; these samples cannot enter an OS
            # keyboard/mouse consumer during this root-controlled trial.
            def capture():
                while not stop.is_set():
                    try:packets.append(bytes(dev.read(0x82,512,timeout=100)))
                    except usb.core.USBTimeoutError:continue
                    except Exception as e:capture_errors.append(type(e).__name__);return
            worker=threading.Thread(target=capture,name='owner_USB_capture',daemon=True);worker.start()
            key=args.private_blob[16:48];tag=args.private_blob[48:64];port=struct.unpack_from('<H',args.private_blob,14)[0]
            bad=frame(1,b'negative-test-01',1) # all-zero HMAC: deliberately invalid
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as sock:
                sock.settimeout(.1);sock.connect((health['ip'],port))
                for _ in range(getattr(args,'negative_count',1)):sock.send(bad)
                try:sock.recv(89);raise RuntimeError('Unauthenticated UDP request unexpectedly received a response')
                except socket.timeout:result['bad_HMAC_no_reply']=True
            result['bad_HMAC_packets_sent']=getattr(args,'negative_count',1)
            client=CaptureClient(health['ip'],port,key,timeout=.3);client.hello()
            session=1;session_range=getattr(args,'initial_session_range',(1,1));matched=[]
            for candidate in range(session_range[0],session_range[1]+1):
                expected_nonce=hmac.new(key,b'RWK1/HELLO/nonce-counter/v1'+tag+struct.pack('>QQ',args.boot_number,candidate),hashlib.sha256).digest()[:16]
                if hmac.compare_digest(client.nonce,expected_nonce):matched.append(candidate)
            if len(matched)!=1:raise RuntimeError('Actual server nonce differs from persistent device boot page')
            session=matched[0];result['initial_authenticated_session']=session
            result['server_nonce_matches_real_boot_counter']=True;result['control_events']=[]
            def command(op,body=b'',ttl=500):
                reply=client.command(op,body,ttl_ms=ttl);result['control_events'].append({'op':op,**{k:reply[k]for k in('status','active','held','sequence')}});save()
                if reply['status']:raise RuntimeError('Authenticated owner refused the input sample')
                return reply
            command(STATUS);command(MOUSE,bytes((0,3,254)));request,reply=client.last_request,client.last_reply
            for _ in range(getattr(args,'duplicate_count',1)):
                if bytes(client.exchange(bytearray(request),client.mac_key,0x82))!=reply:raise RuntimeError('Duplicate response differs')
            result['identical_command_retries_ACKed']=getattr(args,'duplicate_count',1)
            result['identical_command_retry_ACKed']=True;time.sleep(.05)
            command(MOUSE,bytes((0,253,2)));time.sleep(.05)
            command(KEYBOARD,bytes((0,0,0x45,0,0,0,0,0)));time.sleep(.05);command(RELEASE);time.sleep(.05)
            command(KEYBOARD,bytes((2,0,0,0,0,0,0,0)),300);time.sleep(.9)
            if command(STATUS)['held']:raise RuntimeError('Device still holds Shift after lease expiration')
            command(RELEASE);time.sleep(.1)
            sustain=getattr(args,'sustain_seconds',0)
            if sustain:
                # STATUS requests make no USB input. A new authenticated
                # HELLO every20s exercises reconnect/session nonces while
                # consuming no new nonvolatile boot page.
                last_hello=time.monotonic();until=time.monotonic()+sustain
                result['sustained_status_samples']=[]
                while time.monotonic()<until:
                    if context.identity()!=ident:raise RuntimeError('Owner rebooted during sustained acceptance')
                    if time.monotonic()-last_hello>=getattr(args,'renew_interval',20):
                        result['failure_stage']='renew_authenticated_HELLO';save()
                        client.hello();session+=1;last_hello=time.monotonic()
                        expected=hmac.new(key,b'RWK1/HELLO/nonce-counter/v1'+tag+struct.pack('>QQ',args.boot_number,session),hashlib.sha256).digest()[:16]
                        if not hmac.compare_digest(client.nonce,expected):raise RuntimeError('Reconnect reused or skipped the persistent-boot session nonce')
                    result['failure_stage']='sustained_authenticated_STATUS';save()
                    reply=client.command(STATUS)
                    if reply['status'] or reply['held'] or not reply['active']:raise RuntimeError('Sustained authenticated status failed or input remained held')
                    result['sustained_status_samples'].append({'seconds':round(time.monotonic()-started,3),'session':session,'status':reply['status'],'held':reply['held'],
                        'clock':client.last_clock_sample.copy()});save()
                    time.sleep(min(1.,max(0,until-time.monotonic())))
                # Repeat a balanced motion after the old20s reset point.
                command(MOUSE,bytes((0,3,254)));time.sleep(.05)
                command(MOUSE,bytes((0,253,2)));command(RELEASE);time.sleep(.15)
                result['sustained_sessions_verified']=session
            # v21 continues sending neutral states for4*80ms after RELEASE.
            # Keep the single capture reader alive through that bounded tail
            # before switching this endpoint back to diagnostic exchanges.
            # These packets belong in the recorded input stream and decoder.
            result['post_release_capture_tail_seconds']=.45;save()
            time.sleep(.45)
            client.close();client=None;stop.set();worker.join(1)
            if worker.is_alive():raise RuntimeError('USB capture did not stop; no concurrent control transfer allowed')
            worker=None
            if capture_errors:raise RuntimeError('USB capture transport failed')
            result['captured_USB_packets_hex']=[p.hex()for p in packets]
            result['original_Linux_decoder']=check_captured_packets(packets);save()
            if not result['original_Linux_decoder']['verified']:raise RuntimeError('Captured USB samples did not decode to the exact expected input/release')
            result['full_512B_reject']=exchange(b'ECHO'+b'x'*508,b'ERNG')==b'ERNG'
            result['final_stat']=decode_stat(exchange(b'STAT'),expected_irq_ipsr=0 if getattr(args,'autostart',False)else 56,
                allow_zero_libc=getattr(args,'autostart',False));result['final_boot']=decode_boot(exchange(b'BOOT'))
            if sustain:
                result['final_network']=decode_network(exchange(b'NETS'))
                life=decode_lifetime(exchange(b'LIFE'));result['final_lifetime']=life
                if life['feeds']<int(sustain*1.5) or result['final_network']['state']!=5 or result['final_network']['denied_nvm']:
                    raise RuntimeError('Insufficient watchdog refresh or sustained network health')
                result['continuous_runtime_verified']=True
            exchange(b'DONE',b'DONE');result['short_watchdog_requested']=True
            result.update(passed=True,network_to_USB_capture_verified=True,real_OS_input_verified=False,elapsed_seconds=round(time.monotonic()-started,3));save()
        finally:
            if client is not None:client.close()
            stop.set()
            if worker is not None:worker.join(1)
            result['capture_thread_joined']=worker is None or not worker.is_alive()
            if result['capture_thread_joined'] and packets and 'captured_USB_packets_hex'not in result:
                result['captured_USB_packets_hex']=[p.hex()for p in packets]
                result['original_Linux_decoder']=check_captured_packets(packets);save()
            if claimed:
                try:usb.util.release_interface(dev,0)
                except usb.core.USBError as e:
                    if e.errno not in(19,5):raise
            # No rebind to private diagnostics. Independent WDG returns OEM.
            result['MCE_kernel_driver_left_detached']=True

def request_stop(ident):
    """Best-effort bounded DONE after a failed continuous check, never input.

    Only the exact current, legal captured MCE profile is accepted. The capture
    thread must already have joined in run()'s finally block before this call.
    """
    import usb.core
    import usb.util
    from rtl8710bu_usb_context import FreshUsbContext
    result={'requested':False}
    try:
        with FreshUsbContext('1-5')as context:
            if context.identity()!=ident:return {'requested':False,'reason':'MCE node changed'}
            dev=context.own_device(usb.core.find(idVendor=0x1784,idProduct=8,bus=ident['busnum'],address=ident['devnum'],backend=context.backend))
            if dev is None:raise RuntimeError('No exact MCE device')
            cfg=bytes(dev.ctrl_transfer(0x80,6,0x0200,0,32,timeout=500));validate_wire_configuration(cfg)
            if dev.is_kernel_driver_active(0):dev.detach_kernel_driver(0)
            usb.util.claim_interface(dev,0)
            try:
                # A failed diagnostic may leave neutral samples and its reply
                # ahead of DONE. Drain the existing stream while the owner
                # still runs; no reset or RAM/NVM operation is involved.
                result['pending_packets_drained']=0
                until=time.monotonic()+2.;quiet_since=time.monotonic()
                while time.monotonic()<until and result['pending_packets_drained']<128:
                    try:
                        dev.read(0x82,512,timeout=100)
                        result['pending_packets_drained']+=1;quiet_since=time.monotonic()
                    except usb.core.USBTimeoutError:
                        if time.monotonic()-quiet_since>=.4:break
                dev.write(3,b'DONE',timeout=500);result['requested']=True
                # Quiet gaps between neutral resends are normal. Only the
                # exact acknowledgement ends this bounded receive phase.
                until=time.monotonic()+4.
                while time.monotonic()<until:
                    try:answer=bytes(dev.read(0x82,512,timeout=100))
                    except usb.core.USBTimeoutError:continue
                    if answer==b'DONE':result['acknowledged']=True;break
            finally:
                try:usb.util.release_interface(dev,0)
                except usb.core.USBError:pass
    except Exception as error:result['error']=type(error).__name__
    return result
