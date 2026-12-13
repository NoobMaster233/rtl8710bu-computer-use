#!/usr/bin/env python3
"""Pinned RTL8710BU USB read transport, matching its documented ROM bridge.

Only read-selector setup goes OUT. No arbitrary memory writes or nonvolatile
program/erase operations are implemented. USB ownership is process-locked.
"""
import fcntl
from pathlib import Path
import struct
import time

import usb.core
import usb.util


class Receiver:
    VID = 0x0BDA
    PID = 0xB711
    READ_MEMORY = 0x83000000
    READ_FLASH = 0x80000000
    READ_EFUSE = 0x85000000

    def __init__(self, port='1-5', backend=None):
        self.port = port
        self.backend = backend
        self.node = Path('/sys/bus/usb/devices') / port
        self.dev = None
        self.lock = None
        self.claimed = self.detached = False
        self.reads = 0
        self.controls = 0
        self.cleanup_errors = []

    def __enter__(self):
        try:
            self.lock = open(f'/tmp/hy2-rtl8710bu-{self.port}.lock', 'a')
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if tuple((self.node / k).read_text().strip() for k in
                     ('idVendor', 'idProduct')) != ('0bda', 'b711'):
                raise RuntimeError('Pinned USB port is not RTL8710BU Wi-Fi mode')
            bus = int((self.node / 'busnum').read_text())
            address = int((self.node / 'devnum').read_text())
            self.dev = usb.core.find(idVendor=self.VID, idProduct=self.PID,
                                     bus=bus, address=address, backend=self.backend)
            if self.dev is None:
                raise RuntimeError('Cannot open pinned USB device')
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
                self.detached = True
            usb.util.claim_interface(self.dev, 0)
            self.claimed = True
            cpuid = self.read_mem32(0xE000ED00)
            cfg = self.read_mem32(0x400001F0)
            if cpuid != 0x410FC241 or cfg != 0x41000280:
                raise RuntimeError(f'Unexpected native CPU/chip: {cpuid:08x}/{cfg:08x}')
            return self
        except BaseException:
            self.close()
            raise

    def _read_control32(self, register):
        if register not in (0x806C, 0x8090, 0x809C, 0x80F8):
            raise ValueError('Not a read-bridge register')
        data = bytes(self.dev.ctrl_transfer(0xC0, 5, register, 0, 4, timeout=1000))
        self.controls += 1
        if len(data) != 4:
            raise RuntimeError('Truncated USB register read')
        return int.from_bytes(data, 'little')

    def _select(self, address, command):
        if command not in (self.READ_MEMORY, self.READ_FLASH, self.READ_EFUSE):
            raise ValueError('Not a read-only bridge operation')
        # Enforce the bounds at the final USB boundary too. Calling this
        # private helper must not bypass read_mem32's peripheral ACL: an
        # unclocked MMIO read can stall the device even though it is read-only.
        if command == self.READ_MEMORY and (address & 3 or not self._memory_allowed(address)):
            raise ValueError(f'Address outside read ranges: {address:#x}')
        if command == self.READ_FLASH and (address & 3 or not 0 <= address < 0x1000000):
            raise ValueError('Not an aligned 24-bit Flash read offset')
        if command == self.READ_EFUSE and not 0 <= address < 512:
            raise ValueError('Outside bounded eFuse read')
        for register, value in ((0x80F8, address), (0x806C, command)):
            sent = self.dev.ctrl_transfer(0x40, 5, register, 0,
                                          value.to_bytes(4, 'little'), timeout=1000)
            self.controls += 1
            if sent != 4:
                raise RuntimeError('Truncated read-selector setup')
        deadline = time.monotonic() + 1
        for _ in range(255):
            status = self._read_control32(0x806C)
            if status == 0xEAEAEAEA:
                raise RuntimeError('Native bridge unavailable: USB register bus returned eaeaeaea')
            if not status & 0x80000000:
                self.reads += 1
                return self._read_control32(0x809C)
            if time.monotonic() >= deadline:
                break
        raise TimeoutError(f'Indirect read timeout at {address:08x}')

    @staticmethod
    def _memory_allowed(address):
        return (0 <= address < 0x80000 or
                0x08000000 <= address < 0x09000000 or
                0x10000000 <= address < 0x10040000 or
                0x40000000 <= address < 0x40000200 or
                0x40020000 <= address < 0x40020140 or
                0x400C0000 <= address < 0x400C0100 or
                0x400C2000 <= address < 0x400C2080 or
                address in (0x40080078, 0x4008007C) or
                address in (0x400002D8, 0x400002DC, 0x400002E4,
                            0x400002E8, 0x400002EC, 0x400002FC) or
                address in (0xE000ED00, 0xE000ED04, 0xE000ED08, 0xE000ED0C,
                            0xE000ED88, 0xE000EF40, 0xE000EF44))

    def read_mem32(self, address):
        if address & 3 or not self._memory_allowed(address):
            raise ValueError(f'Address outside read ranges: {address:#x}')
        return self._select(address, self.READ_MEMORY)

    def read_flash32(self, offset):
        if offset & 3 or not 0 <= offset < 0x1000000:
            raise ValueError('Not an aligned 24-bit Flash read offset')
        return self._select(offset, self.READ_FLASH)

    def read_efuse8(self, offset):
        if not 0 <= offset < 512:
            raise ValueError('Outside bounded eFuse read')
        return self._select(offset, self.READ_EFUSE) & 0xFF

    def read(self, address, length, *, kind='memory', progress=None):
        if address & 3 or length & 3 or length < 0:
            raise ValueError('Read must be word-aligned')
        reader = self.read_mem32 if kind == 'memory' else self.read_flash32 if kind == 'flash' else None
        if reader is None:
            raise ValueError('Unknown read type')
        if length and kind == 'memory' and not all(self._memory_allowed(a)
                for a in (address, address + length - 4)):
            raise ValueError('Read exceeds memory window')
        data = bytearray()
        for offset in range(0, length, 4):
            data.extend(struct.pack('<I', reader(address + offset)))
            if progress and len(data) % 16384 == 0:
                progress(len(data), length)
        return bytes(data)

    def close(self):
        if self.claimed:
            try:
                usb.util.release_interface(self.dev, 0)
            except Exception as error:
                self.cleanup_errors.append(str(error))
            self.claimed = False
        if self.detached:
            try:
                self.dev.attach_kernel_driver(0)
            except Exception as error:
                self.cleanup_errors.append(str(error))
            self.detached = False
        if self.dev is not None:
            usb.util.dispose_resources(self.dev)
            self.dev = None
        if self.lock is not None:
            self.lock.close()
            self.lock = None

    def __exit__(self, *_):
        self.close()
