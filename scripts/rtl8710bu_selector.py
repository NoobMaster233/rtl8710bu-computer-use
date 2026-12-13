"""Exact reviewed factory-selector single-bit transitions; no erase/pointer write."""
import time
PAIRS={(0xfffffffc,0xfffffff8),(0xfffffff8,0xfffffff0),(0xfffffff0,0xffffffe0),
       (0xffffffe0,0xffffffc0),(0xffffffc0,0xffffff80),
       (0xffffff80,0xffffff00),(0xffffff00,0xfffffe00),
       (0xfffffe00,0xfffffc00),(0xfffffc00,0xfffff800),
       (0xfffff800,0xfffff000),(0xfffff000,0xffffe000),
       (0xffffe000,0xffffc000),(0xffffc000,0xffff8000)}
def program_once(dev,before,after,journal):
    if (before,after)not in PAIRS:raise ValueError('Not an admitted single-bit factory selector transition')
    # Explicitly label the sole deactivation transition; the two odd-ctz
    # destinations are candidate activation. No density/counter claim here.
    purpose='original_selection'if after in(0xfffffff0,0xffffffc0,0xffffff00,0xfffffc00,0xfffff000,0xffffc000) else 'activation'
    if dev.read_flash32(0x5000)!=0x08002000 or dev.read_flash32(0x5004)!=before:
        raise RuntimeError('Exact existing pointer/selector required; never erase metadata')
    if dev.read_mem32(0x100001a0)!=0x1000aced or dev.read_mem32(0x40002800)!=1:raise RuntimeError('Original IRQ/watchdog owner changed')
    journal(purpose+'_single_bit_intent',offset='0x5004',before=hex(before),after=hex(after))
    for register,value in ((0x80f8,0x5004),(0x809c,after),(0x806c,0x81000000)):
        if dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:raise RuntimeError('Short selector request; no retry')
        dev.controls+=1
    until=time.monotonic()+5
    while time.monotonic()<until:
        value=dev._read_control32(0x806c)
        if value==0xeaeaeaea:raise RuntimeError('Bridge unavailable after selector commit; no retry')
        if not value&0x80000000:break
        time.sleep(.001)
    else:raise TimeoutError('Selector program deadline; no retry')
    if dev.read_flash32(0x5000)!=0x08002000 or dev.read_flash32(0x5004)!=after:raise RuntimeError('Exact selector commit readback failed')
    journal(purpose+'_single_bit_verified',offset='0x5004')
