#!/usr/bin/env python3
"""Pure validation shared by the pre-reset guard and the post-reset checker."""

def validate_wire_configuration(data):
    if len(data)<9 or data[0]!=9 or data[1]!=2 or int.from_bytes(data[2:4],'little')!=len(data) or data[4]!=1:
        raise ValueError('Wire configuration header/interface count mismatch')
    offset=0;interface=None;endpoints=[]
    while offset<len(data):
        n=data[offset]
        if n<2 or offset+n>len(data):raise ValueError('Truncated/invalid USB descriptor')
        kind=data[offset+1]
        if kind==4:
            if n!=9 or interface is not None:raise ValueError('Unexpected interface descriptor')
            interface=tuple(data[offset+2:offset+8])
        elif kind==5:
            if n!=7 or interface is None:raise ValueError('Unexpected endpoint descriptor')
            endpoints.append((data[offset+2],data[offset+3]&3,int.from_bytes(data[offset+4:offset+6],'little')))
        offset+=n
    if interface!=(0,0,2,0xff,0xff,0xff):raise ValueError('Wire interface is not the reviewed iNIC shape')
    if len(endpoints)!=2 or {(a,t)for a,t,_ in endpoints}!={(0x82,2),(0x03,2)} or any(n not in (64,512)for _,_,n in endpoints):
        raise ValueError('Wire bulk endpoints differ from reviewed iNIC shape')
    return {'interface':list(interface),'endpoints':[list(e)for e in endpoints]}
