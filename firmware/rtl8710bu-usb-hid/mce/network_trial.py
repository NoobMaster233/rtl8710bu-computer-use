"""Private provisioning and finite association/DHCP/LAN checks; no input."""
from __future__ import annotations
import ipaddress
from pathlib import Path
import struct
import subprocess
import time
import zlib

def load_provision(path):
    path=Path(path)
    if path.stat().st_mode&0o077:raise RuntimeError('Wi-Fi provision file must be private mode0600')
    data=path.read_bytes()
    if len(data)!=164:raise RuntimeError('Private RWC2 must be exactly164 bytes')
    magic,version,size,ssid_n,password_n,port,key,tag,ssid,password=struct.unpack('<4sIIBBH32s16s32s64s',data[:160])
    if (magic!=b'RWC2' or version!=2 or size!=164 or not 1<=ssid_n<=32 or
        not 8<=password_n<=63 or not port or not any(key) or not any(tag) or
        b'\0' in ssid[:ssid_n]+password[:password_n] or
        any(ssid[ssid_n:]) or any(password[password_n:]) or
        zlib.crc32(data[:160])!=struct.unpack('<I',data[160:])[0]):
        raise RuntimeError('Private RWC2 identity/length/CRC is invalid')
    return data

def decode_network(data):
    if len(data)!=64 or data[:4]!=b'NETS':raise RuntimeError('Network health response identity/length mismatch')
    words=struct.unpack('<15I',data[4:])
    if words[:2]!=(0x32485752,2):raise RuntimeError('Unexpected network health version')
    names=('magic version state progress last_error uptime_ms ip_word config_source nonce_ready '
           'input_backend_ready h2c_commands h2c_denied last_h2c last_h2c_length denied_nvm').split()
    result=dict(zip(names,words));result['ip']='.'.join(map(str,data[28:32]));del result['ip_word']
    return result

def ping_private_address(address):
    ip=ipaddress.IPv4Address(address)
    if not ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified:
        raise RuntimeError('Refusing LAN probe outside a valid private unicast address')
    p=subprocess.run(['ping','-n','-c','1','-W','1','-w','2',str(ip)],capture_output=True,text=True,timeout=3)
    return {'verified':p.returncode==0,'exit_code':p.returncode,'address':str(ip),
            'summary':'\n'.join(p.stdout.strip().splitlines()[-3:]),'error':p.stderr.strip()}

def run_network_check(exchange,result,args,started,save):
    blob=args.private_provision
    if len(blob)!=164:raise RuntimeError('Private RWC2 missing before network trial')
    network={'association_verified':False,'DHCP_address_assigned':False,'LAN_ping_verified':False,
             'private_provision_redacted':True,'full_H2C_compatibility_verified':True,'samples':[]}
    result['network']=network
    def sample():
        health=decode_network(exchange(b'NETS'));network['samples'].append(health);network['health']=health
        if save:save()
        if health['nonce_ready'] or health['input_backend_ready']:
            raise RuntimeError('Finite networking candidate unexpectedly enabled nonce/input backend')
        if health['denied_nvm']:raise RuntimeError('Network task reported a denied NVM operation')
        if health['h2c_denied']:
            # Firmware continues to reject these unsupported commands. This
            # read-only LAN diagnosis must report them without confusing an
            # optional command rejection with a failed physical DHCP lease.
            network['full_H2C_compatibility_verified']=False
            network['H2C_commands_denied']=health['h2c_denied']
        if health['state']>=0xe000:raise RuntimeError('Network task reported failure state '+hex(health['state'])+' code '+hex(health['last_error']))
        return health
    while time.monotonic()-started<min(2,args.deadline-3):
        if sample()['state']==1:break
        time.sleep(0.05)
    else:raise RuntimeError('Network task did not reach private configuration wait')
    exchange(b'PRV2'+blob,b'PNOK',private=True)
    while time.monotonic()-started<args.deadline-3:
        health=sample()
        if health['state']>=4:network['association_verified']=True
        if health['state']==5 and health['ip']!='0.0.0.0':
            network['DHCP_address_assigned']=True;break
        time.sleep(0.1)
    else:raise RuntimeError('Finite network association/DHCP deadline reached')
    try:network['LAN_ping']=ping_private_address(health['ip'])
    except (OSError,subprocess.SubprocessError,ValueError,RuntimeError) as error:
        network['LAN_ping']={'verified':False,'error':str(error)}
    network['LAN_ping_verified']=network['LAN_ping']['verified']
    if save:save()
