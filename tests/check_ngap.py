# Decodes PDUs produced by dump_ngap with pycrate (independent ASN.1 implementation).
import sys
from binascii import unhexlify
from pycrate_asn1dir import NGAP
pdu = NGAP.NGAP_PDU_Descriptions.NGAP_PDU
bad = 0
for line in sys.stdin:
    name, hx = line.split()
    try:
        pdu.from_aper(unhexlify(hx))
        ok = pdu.to_aper() == unhexlify(hx)
        txt = pdu.to_asn1()
        print('==', name, 'roundtrip-ok' if ok else 'ROUNDTRIP-DIFF')
        if not ok: bad += 1; print(hx); print(pdu.to_aper().hex())
        if '-v' in sys.argv or not ok: print(txt)
        if '_unk' in txt or 'OPEN_TYPE' in txt: pass
    except Exception as e:
        bad += 1; print('==', name, 'DECODE-FAIL', e)
print('FAILED' if bad else 'ALL OK'); sys.exit(bad)
