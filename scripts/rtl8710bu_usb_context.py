#!/usr/bin/env python3
"""Owned fresh libusb contexts for pinned RTL8710BU re-enumeration.

PyUSB1.3.1 caches its default backend/context. Some USB-passthrough containers
do not receive its hotplug notifications; a new context is required to see a
new devnum. This module reuses the installed library, changes no global backend
and issues no device mutation. Dispose owned Devices before finalizing context.
"""
from pathlib import Path

import usb.backend.libusb1
import usb.core
import usb.util


class FreshUsbContext:
    def __init__(self,port='1-5'):
        self.port=port
        self.backend=None
        self.devices=[]

    def __enter__(self):
        default=usb.backend.libusb1.get_backend()
        if default is None:raise RuntimeError('Installed libusb1 backend is unavailable')
        # PyUSB1.3.1 private constructor: creates a context using the SAME CDLL,
        # without replacing get_backend()'s singleton or monkeypatching globals.
        self.backend=usb.backend.libusb1._LibUSB(default.lib)
        return self

    def identity(self):
        node=Path('/sys/bus/usb/devices')/self.port
        try:
            return {'vid':(node/'idVendor').read_text().strip(),'pid':(node/'idProduct').read_text().strip(),
                    'busnum':int((node/'busnum').read_text()),'devnum':int((node/'devnum').read_text())}
        except (FileNotFoundError,NotADirectoryError):return None

    def own_device(self,device):
        if device is not None and all(device is not d for d in self.devices):self.devices.append(device)
        return device

    def find_pinned(self,expected):
        if self.backend is None:raise RuntimeError('Fresh USB context is not open')
        if expected['vid']!='0bda' or expected['pid'] not in ('b711','1a2b'):
            raise RuntimeError('Fresh context refuses unrelated VID/PID')
        if self.identity()!=expected:return None
        node=Path('/dev/bus/usb')/f"{expected['busnum']:03d}"/f"{expected['devnum']:03d}"
        if not node.exists():return None
        dev=usb.core.find(idVendor=0x0bda,idProduct=int(expected['pid'],16),bus=expected['busnum'],
                          address=expected['devnum'],backend=self.backend)
        if dev is None:return None
        self.own_device(dev)
        dev._ctx.managed_open()
        interface=dev.get_active_configuration()[(0,0)]
        fields=(interface.bInterfaceClass,interface.bInterfaceSubClass,interface.bInterfaceProtocol)
        if expected['pid']=='1a2b' and fields!=(8,6,0x50):raise RuntimeError('Pinned CD interface is not SCSI Bulk-Only')
        if expected['pid']=='b711' and fields[0]!=0xff:raise RuntimeError('Pinned factory Wi-Fi interface is not vendor class')
        if self.identity()!=expected:return None
        return dev

    def close(self):
        first_error=None
        for device in reversed(self.devices):
            try:
                usb.util.dispose_resources(device)
                # Drop the backend's libusb_device reference while its context
                # is still alive. PyUSB's finalizer makes this idempotent.
                backend_device=getattr(getattr(device,'_ctx',None),'dev',None)
                if hasattr(backend_device,'finalize'):backend_device.finalize()
            except Exception as error:
                if first_error is None:first_error=error
        self.devices.clear()
        if self.backend is not None:
            self.backend.finalize()
            self.backend=None
        if first_error is not None:raise first_error

    def __exit__(self,*args):self.close()
