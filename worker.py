#!/usr/bin/env python3
"""cloud_worker.py — derive a slice via mnemonic/phrase list from stdin, print addr:pw CSV."""
import sys, hashlib, time
from ecdsa import SigningKey, SECP256k1
CURVE=SECP256k1
B58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
sk_of=SigningKey.from_string
def b58(h160):
    vh=b"\x00"+h160
    chk=hashlib.sha256(hashlib.sha256(vh).digest()).digest()[:4]
    n=int.from_bytes(vh+chk,"big"); s=""
    while n: n,r=divmod(n,58); s=B58[r]+s
    pad=len(vh)-len(vh.lstrip(b"\x00"))
    return "1"*pad+s
out=[]
sh2=hashlib.sha256
for line in sys.stdin:
    w=line.strip()
    if not w or len(w)<3 or len(w)>40: continue
    try:
        sk=sh2(w.encode()).digest()
        vk=sk_of(sk,curve=CURVE).get_verifying_key()
        pub=vk.to_string("compressed")
        h=hashlib.new("ripemd160",sh2(pub).digest()).digest()
        out.append(f"{b58(h)}:{w}")
    except: pass
sys.stdout.write("\n".join(out))
