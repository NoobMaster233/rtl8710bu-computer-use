#!/usr/bin/env python3
"""Prepare or send a small LAN acceptance sequence to the owner's test page."""
import argparse
import json
from pathlib import Path
import struct
import time

from rwkctl import Client,MOUSE,KEYBOARD,RELEASE,STATUS

PHASES={
    'keyboard':'Use an English keyboard layout and focus the acceptance page text field; types wifi-test and releases.',
    'mouse':'Place pointer inside the acceptance page mouse pad; moves slightly and tests left/right buttons.',
    'lease':'Keep the acceptance page focused; holds left Shift with a300ms lease, then checks release status.'
}

def keyboard_report(character):
    if 'a'<=character<='z':usage=4+ord(character)-ord('a')
    elif character=='-':usage=0x2d
    else:raise ValueError('Acceptance text contains unsupported character')
    return bytes((0,0,usage,0,0,0,0,0))

def run_phase(client,phase,sleep=time.sleep):
    """No claim of OS delivery: every result is only authenticated acceptance.

    finally always requests release, including command failures. If the network
    is lost, the device's independently polled lease remains the fallback.
    """
    if phase not in PHASES:raise ValueError('Unknown acceptance phase')
    events=[]
    def command(op,body=b'',ttl=500):
        reply=client.command(op,body,ttl_ms=ttl)
        events.append({'op':op,'status':reply['status'],'active':reply['active'],
                       'held':reply['held'],'sequence':reply['sequence']})
        if reply['status']:raise RuntimeError('Device refused acceptance command: '+str(reply['status']))
        return reply
    initial=command(STATUS)
    if not initial['active'] or initial['held']:
        raise RuntimeError('Device must have an active session with no currently held input')
    try:
        if phase=='keyboard':
            for character in 'wifi-test':
                command(KEYBOARD,keyboard_report(character))
                sleep(.05)
                command(RELEASE)
                sleep(.05)
        elif phase=='mouse':
            command(MOUSE,struct.pack('Bbb',0,4,3))
            command(MOUSE,struct.pack('Bbb',0,-4,-3))
            for button in (1,2):
                command(MOUSE,bytes((button,0,0)))
                sleep(.05)
                command(RELEASE)
        else:
            command(KEYBOARD,bytes((2,0,0,0,0,0,0,0)),300)
            sleep(.9)
            if command(STATUS)['held']:
                raise RuntimeError('Device still reports held input after the lease expired')
    finally:
        command(RELEASE)
    return {'phase':phase,'commands_accepted':True,'os_input_verified':False,
            'browser_event_record_required':True,'events':events}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--phase',required=True,choices=PHASES)
    p.add_argument('--host');p.add_argument('--port',type=int,default=9444)
    p.add_argument('--key-file',type=Path)
    p.add_argument('--run-input',action='store_true',
                   help='Send the reviewed sequence after the owner has focused the acceptance page')
    args=p.parse_args()
    if not args.run_input:
        print(json.dumps({'phase':args.phase,'instruction':PHASES[args.phase],
                          'input_sent':False,'needs_real_USB_and_WiFi_gates':True},indent=2))
        return 0
    if not args.host or not args.key_file:p.error('--host and --key-file are required for --run-input')
    client=Client(args.host,args.port,args.key_file.read_bytes())
    try:print(json.dumps(run_phase(client,args.phase),indent=2))
    finally:client.close()
    return 0

if __name__=='__main__':raise SystemExit(main())
