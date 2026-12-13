#!/usr/bin/env python3
"""Offline acceptance orchestration failures; no USB or network access."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from accept_mce_lan import run_phase,KEYBOARD,MOUSE,RELEASE,STATUS

class Backend:
    def __init__(self,fail_op=None,held=False,expire=True):
        self.calls=[];self.fail_op=fail_op;self.held=held;self.expire=expire
    def command(self,op,body=b'',ttl_ms=500):
        self.calls.append((op,body,ttl_ms))
        if op==self.fail_op:raise TimeoutError('Offline injected loss')
        if op==KEYBOARD:self.held=True
        elif op==RELEASE:self.held=False
        elif op==STATUS and len(self.calls)>1 and self.expire:self.held=False
        return {'status':0,'active':True,'held':self.held,'sequence':len(self.calls)}

class Tests(unittest.TestCase):
    def test_preview_needs_no_credentials_or_connection(self):
        result=subprocess.run([sys.executable,str(ROOT/'tools/accept_mce_lan.py'),'--phase','keyboard'],
                              text=True,capture_output=True,check=True)
        self.assertIn('"input_sent": false',result.stdout)
    def test_keyboard_failure_still_requests_release(self):
        backend=Backend(fail_op=KEYBOARD)
        with self.assertRaises(TimeoutError):run_phase(backend,'keyboard',lambda _:None)
        self.assertEqual([x[0]for x in backend.calls],[STATUS,KEYBOARD,RELEASE])
    def test_held_input_refuses_to_interfere(self):
        backend=Backend(held=True)
        with self.assertRaises(RuntimeError):run_phase(backend,'keyboard',lambda _:None)
        self.assertEqual([x[0]for x in backend.calls],[STATUS])
    def test_mouse_sequence_uses_only_supported_buttons_and_bounded_motion(self):
        backend=Backend();result=run_phase(backend,'mouse',lambda _:None)
        self.assertFalse(result['os_input_verified'])
        self.assertEqual([x[1][0]for x in backend.calls if x[0]==MOUSE],[0,0,1,2])
        self.assertEqual(backend.calls[-1][0],RELEASE)
    def test_lease_wait_has_no_explicit_release_until_status_check(self):
        backend=Backend();sleeps=[]
        run_phase(backend,'lease',sleeps.append)
        self.assertEqual([x[0]for x in backend.calls],[STATUS,KEYBOARD,STATUS,RELEASE])
        self.assertEqual(backend.calls[1][2],300)
        self.assertEqual(sleeps,[.9])
    def test_lease_failure_still_requests_release(self):
        backend=Backend(expire=False)
        with self.assertRaises(RuntimeError):run_phase(backend,'lease',lambda _:None)
        self.assertEqual(backend.calls[-1][0],RELEASE)

if __name__=='__main__':unittest.main(verbosity=2)
