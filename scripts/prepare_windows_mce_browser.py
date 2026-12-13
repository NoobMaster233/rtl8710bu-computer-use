#!/usr/bin/env python3
"""Open the dedicated acceptance page in the already logged-in Windows session.

One temporary interactive task and an isolated Edge profile. Debugging listens
on Windows loopback only; access it using the existing authenticated SSH tunnel.
No dongle command or input is sent by this setup utility.
"""
import argparse
import base64
import json
from pathlib import Path
import subprocess

SSH=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','-o','StrictHostKeyChecking=yes',
     '-o','LogLevel=ERROR']
SCRIPT=r'''
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$sessions=@(Get-Process explorer -ErrorAction SilentlyContinue|Select-Object -ExpandProperty SessionId)
if($sessions.Count -eq 0){throw 'No logged-in desktop session'}
$browser='C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
if(!(Test-Path $browser)){throw 'Verified Edge path is missing'}
$profile=Join-Path $env:TEMP 'hy2-mce-acceptance-v19'
New-Item -ItemType Directory -Force -Path $profile|Out-Null
$arguments='--remote-debugging-port=18712 --remote-debugging-address=127.0.0.1 --no-first-run --no-default-browser-check --window-size=1000,900 --user-data-dir="'+$profile+'" --app=http://192.168.10.40:18711/'
$action=New-ScheduledTaskAction -Execute $browser -Argument $arguments
$owner=[System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-ScheduledTaskPrincipal -UserId $owner.User.Value -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 4)
$name='Hy2MceAcceptanceV19'
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force|Out-Null
Start-ScheduledTask -TaskName $name
[pscustomobject]@{Task=$name;Profile=$profile;Sessions=$sessions;URL='http://192.168.10.40:18711/';DebugEndpoint='127.0.0.1:18712';InputSent=$false}|ConvertTo-Json -Compress
'''


def powershell(script,host,user,known_hosts):
    encoded=base64.b64encode(script.encode('utf-16le')).decode('ascii')
    return subprocess.run([*SSH,'-o','UserKnownHostsFile='+str(known_hosts),user+'@'+host,
                           'powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand '+encoded],
                          capture_output=True,timeout=30)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',action='store_true')
    p.add_argument('--host',required=True)
    p.add_argument('--user',default='wqzgo')
    p.add_argument('--known-hosts',type=Path,required=True)
    a=p.parse_args()
    if not a.run:
        p.error('Explicit --run required for the dedicated GUI setup task')
    result=powershell(SCRIPT,a.host,a.user,a.known_hosts)
    print(result.stdout.decode('utf-8',errors='replace'))
    if result.returncode:
        print(result.stderr.decode('utf-8',errors='replace')[:2000])
    return result.returncode


if __name__=='__main__':raise SystemExit(main())
