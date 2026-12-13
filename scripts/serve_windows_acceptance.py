#!/usr/bin/env python3
"""Bounded LAN server exposing only the dedicated, credential-free input page."""
import argparse
import http.server
from pathlib import Path
import threading

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--seconds',type=int,default=7200)
a=p.parse_args()
if not 60<=a.seconds<=14400:p.error('Bounded duration 60..14400 required')
page=(Path(__file__).resolve().parents[1]/'firmware/rtl8710bu-usb-hid/mce/acceptance.html').read_bytes()
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split('?')[0] not in ('/','/index.html'):
            self.send_error(404);return
        self.send_response(200);self.send_header('Content-Type','text/html;charset=utf-8')
        self.send_header('Content-Length',str(len(page)));self.end_headers();self.wfile.write(page)
    def log_message(self,*args):pass
server=http.server.ThreadingHTTPServer(('192.168.10.40',18711),Handler)
timer=threading.Timer(a.seconds,server.shutdown);timer.daemon=True;timer.start()
print('Dedicated acceptance page on LAN18711',flush=True)
server.serve_forever();server.server_close()
