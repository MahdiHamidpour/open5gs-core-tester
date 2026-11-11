#!/usr/bin/env python3
"""Minimal mock 5GC/EPC used to exercise the tester without a real core.

It is NOT a core network: it implements just enough AMF/MME/UPF behaviour to answer the
built-in test cases, and it is written independently from the C++ code (ASN.1 handled by
pycrate, crypto by `cryptography`) so that it doubles as a cross-check of the encoders.

Transport: NGAP on TCP 38412 and S1AP on TCP 36412, each PDU prefixed by a 4 byte length
(select "TCP (mock core)" as transport in the tester). GTP-U echo responder on UDP 2152.

    pip install pycrate cryptography
    python3 tools/mock_core.py [--bind 127.0.0.5] [--gtp 127.0.0.7]
"""
import argparse, asyncio, hashlib, hmac, os, struct, sys, warnings
warnings.filterwarnings("ignore")
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    from pycrate_asn1dir import NGAP, S1AP
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import cmac

MCC, MNC, TAC = "999", "70", 1
SUBS = {"999700000000001": ("465B5CE8B199B49FAA5F0A2EE238A6BC", "E8ED289DEBA952E4283B54E88E6183CA"),
        "999700000000002": ("465B5CE8B199B49FAA5F0A2EE238A6BC", "E8ED289DEBA952E4283B54E88E6183CA")}
UPF_ADDR = "127.0.0.7"
VERBOSE = False

def log(*a):
    print(*a, flush=True)

# ----------------------------------------------------------------------------- crypto
def aes(k, b):
    e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return e.update(b) + e.finalize()
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def rot(b, n): return b[n:] + b[:n]
def milenage(k, opc, rand, sqn, amf):
    temp = aes(k, xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = xor(aes(k, xor(temp, rot(xor(in1, opc), 8))), opc)
    def f(r, c):
        t = bytearray(rot(xor(temp, opc), r)); t[15] ^= c
        return xor(aes(k, bytes(t)), opc)
    o2 = f(0, 1)
    return dict(maca=out1[:8], macs=out1[8:], res=o2[8:], ak=o2[:6], ck=f(4, 2), ik=f(8, 4), akstar=f(12, 8)[:6])
def kdf(key, fc, *params):
    s = bytes([fc])
    for p in params: s += p + struct.pack(">H", len(p))
    return hmac.new(key, s, hashlib.sha256).digest()
def nas_mac(key, count, direction, msg):
    c = cmac.CMAC(algorithms.AES(key))
    c.update(struct.pack(">IB3x", count, direction << 2) + msg)
    return c.finalize()[:4]
def nas_cipher(key, count, direction, msg):
    iv = struct.pack(">IB3x8x", count, direction << 2)
    e = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return e.update(msg) + e.finalize()
def plmn_bytes():
    d = [int(x) for x in MCC] + [int(x) for x in MNC]
    if len(MNC) == 2: return bytes([d[1] << 4 | d[0], 0xf0 | d[2], d[4] << 4 | d[3]])
    return bytes([d[1] << 4 | d[0], d[5] << 4 | d[2], d[4] << 4 | d[3]])
def ip4(s): return bytes(int(x) for x in s.split("."))

class Sec:
    def __init__(self): self.kint = self.kenc = None; self.ul = 0; self.dl = 0; self.enc = 2; self.active = False

SQN = [0x000000000100]

# ----------------------------------------------------------------------------- generic server
class Conn:
    def __init__(self, reader, writer, name):
        self.r, self.w, self.name = reader, writer, name
    def send(self, pdu):
        self.w.write(struct.pack(">I", len(pdu)) + pdu)
    async def loop(self):
        log(f"[{self.name}] node connected")
        try:
            while True:
                hdr = await self.r.readexactly(4)
                pdu = await self.r.readexactly(struct.unpack(">I", hdr)[0])
                try:
                    self.handle(pdu)
                except Exception as e:      # keep the association alive, report the problem
                    import traceback; traceback.print_exc()
                    log(f"[{self.name}] ERROR handling PDU: {e}")
        except (asyncio.IncompleteReadError, ConnectionError):
            log(f"[{self.name}] node disconnected")

def ies_of(val):
    """pycrate value -> (kind, procedure code, {ie id: value})"""
    kind, body = val
    return kind, body["procedureCode"], {ie["id"]: ie["value"][1] for ie in body["value"][1]["protocolIEs"]}

# ============================================================================= 5G
class NgUe:
    def __init__(self, ran_id, amf_id):
        self.ran, self.amf = ran_id, amf_id
        self.imsi = None; self.sec = Sec(); self.kamf = None; self.xres = None
        self.rand = None; self.sessions = {}; self.tmsi = None; self.reg_pending = None

class Amf(Conn):
    ues = {}          # persistent across connections: imsi -> NgUe
    by_tmsi = {}
    next_amf_id = [1]
    next_tmsi = [0xC0000001]
    next_teid = [0x100]
    next_ip = [2]

    def __init__(self, r, w):
        super().__init__(r, w, "AMF")
        self.pdu = NGAP.NGAP_PDU_Descriptions.NGAP_PDU
        self.by_ran = {}

    # ---- NGAP helpers
    def enc(self, kind, proc, crit, msg, ies):
        self.pdu.set_val((kind, {"procedureCode": proc, "criticality": crit,
                                 "value": (msg, {"protocolIEs": [{"id": i, "criticality": c, "value": v} for i, c, v in ies]})}))
        self.send(self.pdu.to_aper())
    def ids(self, ue, crit="reject"):
        return [(10, crit, ("AMF-UE-NGAP-ID", ue.amf)), (85, crit, ("RAN-UE-NGAP-ID", ue.ran))]
    def dl_nas(self, ue, nas):
        self.enc("initiatingMessage", 4, "ignore", "DownlinkNASTransport", self.ids(ue) + [(38, "reject", ("NAS-PDU", nas))])
    def protect(self, ue, plain, hdr=2):
        s = ue.sec
        body = nas_cipher(s.kenc, s.dl, 1, plain) if (hdr in (2, 4) and s.enc == 2) else plain
        sn = bytes([s.dl & 0xff])
        mac = nas_mac(s.kint, s.dl, 1, sn + body)
        s.dl += 1
        return bytes([0x7e, hdr]) + mac + sn + body
    def unprotect(self, ue, nas):
        """returns (plain, mac_ok)"""
        if nas[1] & 0xf == 0: return nas, True
        hdr, mac, sn, body = nas[1] & 0xf, nas[2:6], nas[6], nas[7:]
        s = ue.sec
        if s.kint is None: return body, False
        count = (s.ul & ~0xff) | sn
        ok = nas_mac(s.kint, count, 0, bytes([sn]) + body) == mac
        if hdr in (2, 4) and s.enc == 2: body = nas_cipher(s.kenc, count, 0, body)
        if ok: s.ul = count + 1
        return body, ok

    # ---- NGAP dispatch
    def handle(self, raw):
        self.pdu.from_aper(raw)
        kind, proc, ies = ies_of(self.pdu.get_val())
        if VERBOSE: log(f"[AMF] <- {kind} proc {proc} ies {sorted(ies)}")
        if proc == 21:
            guami = {"pLMNIdentity": plmn_bytes(), "aMFRegionID": (2, 8), "aMFSetID": (1, 10), "aMFPointer": (0, 6)}
            self.enc("successfulOutcome", 21, "reject", "NGSetupResponse", [
                (1, "reject", ("AMFName", "mock-amf")),
                (96, "reject", ("ServedGUAMIList", [{"gUAMI": guami}])),
                (86, "ignore", ("RelativeAMFCapacity", 255)),
                (80, "reject", ("PLMNSupportList", [{"pLMNIdentity": plmn_bytes(), "sliceSupportList": [{"s-NSSAI": {"sST": b"\x01"}}]}]))])
        elif proc == 20:
            self.enc("successfulOutcome", 20, "reject", "NGResetAcknowledge", [])
        elif proc == 35:
            self.enc("successfulOutcome", 35, "reject", "RANConfigurationUpdateAcknowledge", [])
        elif proc == 15:
            self.initial_ue(ies)
        elif proc == 46:
            ue = self.by_ran.get(ies[85])
            if ue: self.nas(ue, ies[38])
        elif proc == 42:
            ue = self.by_ran.get(ies[85])
            if ue: self.release(ue)
        elif proc == 41 and kind == "successfulOutcome":
            self.by_ran.pop(ies[85], None)
        elif proc in (14, 29, 28, 26, 44, 9):
            ue = self.by_ran.get(ies.get(85))
            for item in (ies.get(75) or ies.get(72) or []) if kind == "successfulOutcome" and ue else []:
                tnl = item["pDUSessionResourceSetupResponseTransfer"][1]["dLQosFlowPerTNLInformation"]["uPTransportLayerInformation"][1]
                Upf.tunnels[ue.sessions[item["pDUSessionID"]]["teid"]] = tnl["gTP-TEID"]
        else:
            log(f"[AMF] unhandled NGAP procedure {proc}")

    def release(self, ue, cause=("nas", "normal-release")):
        self.enc("initiatingMessage", 41, "reject", "UEContextReleaseCommand", [
            (114, "reject", ("UE-NGAP-IDs", ("uE-NGAP-ID-pair", {"aMF-UE-NGAP-ID": ue.amf, "rAN-UE-NGAP-ID": ue.ran}))),
            (15, "ignore", ("Cause", cause))])

    def initial_ue(self, ies):
        nas = ies[38]
        ran = ies[85]
        ue = None
        if 26 in ies:                               # 5G-S-TMSI
            ue = Amf.by_tmsi.get(ies[26]["fiveG-TMSI"])
        if ue is None:
            ue = NgUe(ran, 0)
        ue.ran = ran
        ue.amf = Amf.next_amf_id[0]; Amf.next_amf_id[0] += 1
        self.by_ran[ran] = ue
        self.nas(ue, nas, initial=True)

    # ---- NAS
    def nas(self, ue, raw, initial=False):
        plain, ok = self.unprotect(ue, raw)
        protected = raw[1] & 0xf != 0
        if plain[0] == 0x7e: mtype = plain[2]
        else: mtype = None
        if VERBOSE: log(f"[AMF] NAS type {mtype:#x} protected={protected} mac_ok={ok}")
        if protected and not ok:
            log("[AMF] NAS MAC verification FAILED"); self.dl_nas(ue, bytes([0x7e, 0, 0x44, 9])); return
        if mtype == 0x41: self.registration_request(ue, plain, protected)
        elif mtype == 0x57: self.auth_response(ue, plain)
        elif mtype == 0x59: self.auth_failure(ue, plain)
        elif mtype == 0x5e: self.smc_complete(ue, plain)
        elif mtype == 0x5f: self.release(ue)
        elif mtype == 0x43: pass
        elif mtype == 0x4c: self.service_request(ue, plain)
        elif mtype == 0x45: self.dereg(ue, plain)
        elif mtype == 0x67: self.ul_transport(ue, plain)
        elif mtype in (0x64, 0x55, 0x48, 0x5c): pass
        else: log(f"[AMF] unhandled NAS message {mtype:#x}")

    def registration_request(self, ue, plain, protected):
        idlen = struct.unpack(">H", plain[4:6])[0]
        ident = plain[6:6 + idlen]
        reg_type = plain[3] & 7
        if ident[0] & 7 == 1:                       # SUCI, null scheme
            assert ident[1:4] == plmn_bytes(), "SUCI PLMN mismatch"
            assert ident[4:8] == b"\x00\x00\x00\x00", "unexpected routing indicator / scheme"
            digits = "".join(f"{b & 0xf}{b >> 4:x}" for b in ident[8:]).rstrip("f")
            imsi = MCC + MNC + digits
            if imsi not in SUBS:
                self.dl_nas(ue, bytes([0x7e, 0, 0x44, 3])); return
            old = Amf.ues.get(imsi)
            ue.imsi = imsi; ue.sec = Sec(); ue.sessions = {}
            Amf.ues[imsi] = ue
            self.send_auth(ue)
        elif ident[0] & 7 == 2 and protected:       # 5G-GUTI with valid security context
            # NAS message container must decrypt to a full Registration Request
            rest = plain[6 + idlen:]
            cont = self.find_ie(rest, 0x71)
            assert cont is not None, "registration update without NAS message container"
            inner = nas_cipher(ue.sec.kenc, ue.sec.ul - 1, 0, cont) if ue.sec.enc == 2 else cont
            assert inner[:3] == bytes([0x7e, 0, 0x41]), "NAS message container does not decrypt to a Registration Request"
            assert inner[3] & 7 == reg_type
            self.dl_nas(ue, self.protect(ue, self.registration_accept(ue)))
        else:
            self.dl_nas(ue, bytes([0x7e, 0, 0x5b, 0x01]))      # Identity Request (SUCI)

    @staticmethod
    def find_ie(buf, want):
        i = 0
        while i < len(buf):
            iei = buf[i]
            if iei >= 0x80: i += 1; continue
            if 0x70 <= iei <= 0x7f:
                l = struct.unpack(">H", buf[i + 1:i + 3])[0]; v = buf[i + 3:i + 3 + l]; i += 3 + l
            else:
                l = buf[i + 1]; v = buf[i + 2:i + 2 + l]; i += 2 + l
            if iei == want: return v
        return None

    def send_auth(self, ue, sqn=None):
        k, opc = (bytes.fromhex(x) for x in SUBS[ue.imsi])
        if sqn is None:
            SQN[0] += 32; sqn = SQN[0].to_bytes(6, "big")
        ue.rand = os.urandom(16)
        amf = b"\x80\x00"
        m = milenage(k, opc, ue.rand, sqn, amf)
        autn = xor(sqn, m["ak"]) + amf + m["maca"]
        snn = f"5G:mnc{int(MNC):03d}.mcc{MCC}.3gppnetwork.org".encode()
        ue.xres = kdf(m["ck"] + m["ik"], 0x6B, snn, ue.rand, m["res"])[16:]
        kausf = kdf(m["ck"] + m["ik"], 0x6A, snn, autn[:6])
        kseaf = kdf(kausf, 0x6C, snn)
        ue.kamf = kdf(kseaf, 0x6D, ue.imsi.encode(), b"\x00\x00")
        self.dl_nas(ue, bytes([0x7e, 0, 0x56, 0x01, 0x02, 0, 0, 0x21]) + ue.rand + bytes([0x20, 0x10]) + autn)

    def auth_response(self, ue, plain):
        res = plain[5:5 + plain[4]]
        if res != ue.xres:
            log("[AMF] RES* mismatch -> Authentication Reject")
            self.dl_nas(ue, bytes([0x7e, 0, 0x58])); return
        s = ue.sec = Sec()
        s.kenc = kdf(ue.kamf, 0x69, b"\x01", b"\x02")[16:]
        s.kint = kdf(ue.kamf, 0x69, b"\x02", b"\x02")[16:]
        # Security Mode Command: 5G-EA2 / 5G-IA2, ngKSI 1, replayed capabilities, IMEISV request
        smc = bytes([0x7e, 0, 0x5d, 0x22, 0x01, 0x02, 0xa0, 0x20, 0xe1])
        self.dl_nas(ue, self.protect(ue, smc, hdr=3))

    def auth_failure(self, ue, plain):
        cause = plain[3]
        if cause == 21:
            auts = plain[6:20]
            k, opc = (bytes.fromhex(x) for x in SUBS[ue.imsi])
            akstar = milenage(k, opc, ue.rand, b"\0" * 6, b"\0\0")["akstar"]
            sqn_ms = xor(auts[:6], akstar)
            assert milenage(k, opc, ue.rand, sqn_ms, b"\0\0")["macs"] == auts[6:], "AUTS MAC-S invalid"
            log("[AMF] SQN re-synchronisation, AUTS valid")
            self.send_auth(ue, (int.from_bytes(sqn_ms, "big") + 32).to_bytes(6, "big"))
        else:
            self.dl_nas(ue, bytes([0x7e, 0, 0x58]))

    def smc_complete(self, ue, plain):
        rest = plain[3:]
        imeisv = self.find_ie(rest, 0x77)
        cont = self.find_ie(rest, 0x71)
        assert imeisv is not None and imeisv[0] & 7 == 5, "IMEISV missing in Security Mode Complete"
        assert cont is not None and cont[:3] == bytes([0x7e, 0, 0x41]), "NAS message container missing"
        assert self.find_ie(cont[6 + struct.unpack(">H", cont[4:6])[0]:], 0x2f) is not None, "requested NSSAI missing"
        ue.ready = True
        self.enc("initiatingMessage", 14, "reject", "InitialContextSetupRequest", self.ids(ue) + [
            (28, "reject", ("GUAMI", {"pLMNIdentity": plmn_bytes(), "aMFRegionID": (2, 8), "aMFSetID": (1, 10), "aMFPointer": (0, 6)})),
            (0, "reject", ("AllowedNSSAI", [{"s-NSSAI": {"sST": b"\x01"}}])),
            (119, "reject", ("UESecurityCapabilities", {"nRencryptionAlgorithms": (0xa000, 16), "nRintegrityProtectionAlgorithms": (0x2000, 16),
                                                        "eUTRAencryptionAlgorithms": (0, 16), "eUTRAintegrityProtectionAlgorithms": (0, 16)})),
            (94, "reject", ("SecurityKey", (0, 256))),
            (38, "ignore", ("NAS-PDU", self.protect(ue, self.registration_accept(ue))))])

    def registration_accept(self, ue):
        if ue.tmsi: Amf.by_tmsi.pop(ue.tmsi, None)
        ue.tmsi = struct.pack(">I", Amf.next_tmsi[0]); Amf.next_tmsi[0] += 1
        Amf.by_tmsi[ue.tmsi] = ue
        guti = bytes([0xf2]) + plmn_bytes() + bytes([0x02, 0x00, 0x40]) + ue.tmsi
        tai = bytes([0x54, 0x07, 0x00]) + plmn_bytes() + TAC.to_bytes(3, "big")
        return bytes([0x7e, 0, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b]) + guti + tai + bytes([0x15, 0x02, 0x01, 0x01, 0x5e, 0x01, 0x1e])

    def service_request(self, ue, plain):
        if ue.imsi is None:
            self.dl_nas(ue, bytes([0x7e, 0, 0x4d, 9])); return
        idlen = struct.unpack(">H", plain[4:6])[0]
        rest = plain[6 + idlen:]
        cont = self.find_ie(rest, 0x71)
        active = []
        if cont is not None:
            inner = nas_cipher(ue.sec.kenc, ue.sec.ul - 1, 0, cont) if ue.sec.enc == 2 else cont
            assert inner[:3] == bytes([0x7e, 0, 0x4c]), "service request container does not decrypt"
            ilen = struct.unpack(">H", inner[4:6])[0]
            uds = self.find_ie(inner[6 + ilen:], 0x40)
            if uds: active = [p for p in ue.sessions if uds[p // 8] >> (p % 8) & 1]
        ies = self.ids(ue) + [
            (28, "reject", ("GUAMI", {"pLMNIdentity": plmn_bytes(), "aMFRegionID": (2, 8), "aMFSetID": (1, 10), "aMFPointer": (0, 6)}))]
        if active:
            ies.append((71, "reject", ("PDUSessionResourceSetupListCxtReq", [
                {"pDUSessionID": p, "s-NSSAI": {"sST": b"\x01"},
                 "pDUSessionResourceSetupRequestTransfer": self.transfer(ue.sessions[p])} for p in active])))
        ies += [(0, "reject", ("AllowedNSSAI", [{"s-NSSAI": {"sST": b"\x01"}}])),
                (119, "reject", ("UESecurityCapabilities", {"nRencryptionAlgorithms": (0xa000, 16), "nRintegrityProtectionAlgorithms": (0x2000, 16),
                                                            "eUTRAencryptionAlgorithms": (0, 16), "eUTRAintegrityProtectionAlgorithms": (0, 16)})),
                (94, "reject", ("SecurityKey", (0, 256))),
                (38, "ignore", ("NAS-PDU", self.protect(ue, bytes([0x7e, 0, 0x4e]))))]
        self.enc("initiatingMessage", 14, "reject", "InitialContextSetupRequest", ies)

    def dereg(self, ue, plain):
        switch_off = plain[3] & 0x08
        if not switch_off: self.dl_nas(ue, self.protect(ue, bytes([0x7e, 0, 0x46])))
        if ue.tmsi: Amf.by_tmsi.pop(ue.tmsi, None)
        if ue.imsi: Amf.ues.pop(ue.imsi, None)
        ue.sessions = {}
        self.release(ue, ("nas", "deregister"))

    def transfer(self, sess):
        t = NGAP.NGAP_IEs.PDUSessionResourceSetupRequestTransfer
        t.set_val({"protocolIEs": [
            {"id": 130, "criticality": "reject", "value": ("PDUSessionAggregateMaximumBitRate",
                {"pDUSessionAggregateMaximumBitRateDL": 1000000000, "pDUSessionAggregateMaximumBitRateUL": 1000000000})},
            {"id": 139, "criticality": "reject", "value": ("UPTransportLayerInformation", ("gTPTunnel",
                {"transportLayerAddress": (int.from_bytes(ip4(UPF_ADDR), "big"), 32), "gTP-TEID": sess["teid"]}))},
            {"id": 134, "criticality": "reject", "value": ("PDUSessionType", "ipv4")},
            {"id": 136, "criticality": "reject", "value": ("QosFlowSetupRequestList", [
                {"qosFlowIdentifier": 1, "qosFlowLevelQosParameters": {
                    "qosCharacteristics": ("nonDynamic5QI", {"fiveQI": 9}),
                    "allocationAndRetentionPriority": {"priorityLevelARP": 8, "pre-emptionCapability": "shall-not-trigger-pre-emption",
                                                       "pre-emptionVulnerability": "not-pre-emptable"}}}])}]})
        return t.to_aper()

    def ul_transport(self, ue, plain):
        clen = struct.unpack(">H", plain[4:6])[0]
        sm = plain[6:6 + clen]
        rest = plain[6 + clen:]
        psi, pti, smtype = sm[1], sm[2], sm[3]
        assert rest[0] == 0x12 and rest[1] == psi, "PDU session ID IE missing in UL NAS transport"
        def dl(sm_msg):
            return self.protect(ue, bytes([0x7e, 0, 0x68, 0x01]) + struct.pack(">H", len(sm_msg)) + sm_msg + bytes([0x12, psi]))
        if smtype == 0xc1:
            dnn = self.find_ie(rest[2:], 0x25)
            assert dnn == b"\x08internet", f"unexpected DNN {dnn}"
            assert self.find_ie(rest[2:], 0x22) is not None, "S-NSSAI missing"
            sess = {"teid": struct.pack(">I", Amf.next_teid[0]), "ip": bytes([10, 45, 0, Amf.next_ip[0]])}
            Amf.next_teid[0] += 1; Amf.next_ip[0] = Amf.next_ip[0] % 250 + 2
            ue.sessions[psi] = sess
            accept = bytes([0x2e, psi, pti, 0xc2, 0x11,
                            0x00, 0x09, 0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xff, 0x01,      # QoS rules
                            0x06, 0x06, 0x03, 0xe8, 0x06, 0x03, 0xe8,                              # session AMBR
                            0x59, 0x1a,                                                            # 5GSM cause (TV)
                            0x29, 0x05, 0x01]) + sess["ip"] + bytes([0x22, 0x01, 0x01, 0x25, 0x09]) + b"\x08internet"
            self.enc("initiatingMessage", 29, "reject", "PDUSessionResourceSetupRequest", self.ids(ue) + [
                (74, "reject", ("PDUSessionResourceSetupListSUReq", [
                    {"pDUSessionID": psi, "pDUSessionNAS-PDU": dl(accept), "s-NSSAI": {"sST": b"\x01"},
                     "pDUSessionResourceSetupRequestTransfer": self.transfer(sess)}]))])
        elif smtype == 0xd1:
            cmd = bytes([0x2e, psi, pti, 0xd3, 0x24])
            rel = NGAP.NGAP_IEs.PDUSessionResourceReleaseCommandTransfer
            rel.set_val({"cause": ("nas", "normal-release")})
            self.enc("initiatingMessage", 28, "reject", "PDUSessionResourceReleaseCommand", self.ids(ue) + [
                (38, "ignore", ("NAS-PDU", dl(cmd))),
                (79, "reject", ("PDUSessionResourceToReleaseListRelCmd", [
                    {"pDUSessionID": psi, "pDUSessionResourceReleaseCommandTransfer": rel.to_aper()}]))])
            ue.sessions.pop(psi, None)
        elif smtype == 0xc9:
            self.dl_nas(ue, dl(bytes([0x2e, psi, pti, 0xcb])))
        elif smtype in (0xd4, 0xcc):
            pass
        else:
            log(f"[AMF] unhandled 5GSM message {smtype:#x}")

# ============================================================================= LTE
class S1Ue:
    def __init__(self):
        self.enb = self.mme = 0; self.imsi = None; self.sec = Sec(); self.kasme = None
        self.xres = None; self.rand = None; self.tmsi = None; self.bearers = {}; self.pti = 0; self.esm_pending = False

class Mme(Conn):
    by_tmsi = {}
    next_mme_id = [1]
    next_tmsi = [0xD0000001]
    next_teid = [0x500]
    next_ip = [2]

    def __init__(self, r, w):
        super().__init__(r, w, "MME")
        self.pdu = S1AP.S1AP_PDU_Descriptions.S1AP_PDU
        self.by_enb = {}

    def enc(self, kind, proc, crit, msg, ies):
        self.pdu.set_val((kind, {"procedureCode": proc, "criticality": crit,
                                 "value": (msg, {"protocolIEs": [{"id": i, "criticality": c, "value": v} for i, c, v in ies]})}))
        self.send(self.pdu.to_aper())
    def ids(self, ue, crit="reject"):
        return [(0, crit, ("MME-UE-S1AP-ID", ue.mme)), (8, crit, ("ENB-UE-S1AP-ID", ue.enb))]
    def dl_nas(self, ue, nas):
        self.enc("initiatingMessage", 11, "ignore", "DownlinkNASTransport", self.ids(ue) + [(26, "reject", ("NAS-PDU", nas))])
    def protect(self, ue, plain, hdr=2):
        s = ue.sec
        body = nas_cipher(s.kenc, s.dl, 1, plain) if (hdr in (2, 4) and s.enc == 2) else plain
        sn = bytes([s.dl & 0xff])
        mac = nas_mac(s.kint, s.dl, 1, sn + body)
        s.dl += 1
        return bytes([hdr << 4 | 7]) + mac + sn + body
    def unprotect(self, ue, nas):
        hdr = nas[0] >> 4
        if hdr == 0: return nas, True
        mac, sn, body = nas[1:5], nas[5], nas[6:]
        s = ue.sec
        if s.kint is None: return body, False
        count = (s.ul & ~0xff) | sn
        ok = nas_mac(s.kint, count, 0, bytes([sn]) + body) == mac
        if hdr in (2, 4) and s.enc == 2: body = nas_cipher(s.kenc, count, 0, body)
        if ok: s.ul = count + 1
        return body, ok

    def handle(self, raw):
        self.pdu.from_aper(raw)
        kind, proc, ies = ies_of(self.pdu.get_val())
        if VERBOSE: log(f"[MME] <- {kind} proc {proc} ies {sorted(ies)}")
        if proc == 17:
            self.enc("successfulOutcome", 17, "reject", "S1SetupResponse", [
                (61, "ignore", ("MMEname", "mock-mme")),
                (105, "reject", ("ServedGUMMEIs", [{"servedPLMNs": [plmn_bytes()], "servedGroupIDs": [b"\x00\x02"], "servedMMECs": [b"\x01"]}])),
                (87, "ignore", ("RelativeMMECapacity", 255))])
        elif proc == 14:
            self.enc("successfulOutcome", 14, "reject", "ResetAcknowledge", [])
        elif proc == 29:
            self.enc("successfulOutcome", 29, "reject", "ENBConfigurationUpdateAcknowledge", [])
        elif proc == 12:
            self.initial_ue(ies)
        elif proc == 13:
            ue = self.by_enb.get(ies[8])
            if ue: self.nas(ue, ies[26])
        elif proc == 18:
            ue = self.by_enb.get(ies[8])
            if ue: self.release(ue)
        elif proc == 23 and kind == "successfulOutcome":
            self.by_enb.pop(ies[8], None)
        elif proc in (9, 5) and kind == "successfulOutcome":
            ue = self.by_enb.get(ies.get(8))
            for it in (ies.get(51) or ies.get(28) or []) if ue else []:
                v = it["value"][1]
                Upf.tunnels[ue.bearers[v["e-RAB-ID"]]["teid"]] = v["gTP-TEID"]
        elif proc in (6, 7, 22, 15):
            pass
        else:
            log(f"[MME] unhandled S1AP procedure {proc}")

    def release(self, ue, cause=("nas", "normal-release")):
        self.enc("initiatingMessage", 23, "reject", "UEContextReleaseCommand", [
            (99, "reject", ("UE-S1AP-IDs", ("uE-S1AP-ID-pair", {"mME-UE-S1AP-ID": ue.mme, "eNB-UE-S1AP-ID": ue.enb}))),
            (2, "ignore", ("Cause", cause))])

    def initial_ue(self, ies):
        nas = ies[26]
        ue = Mme.by_tmsi.get(ies[96]["m-TMSI"]) if 96 in ies else None
        if ue is None: ue = S1Ue()
        ue.enb = ies[8]
        ue.mme = Mme.next_mme_id[0]; Mme.next_mme_id[0] += 1
        self.by_enb[ue.enb] = ue
        if nas[0] == 0xc7:                              # short Service Request
            s = ue.sec
            if s.kint is None: self.dl_nas(ue, bytes([0x07, 0x4e, 9])); return
            count = (s.ul & ~0x1f) | (nas[1] & 0x1f)
            assert nas_mac(s.kint, count, 0, nas[:2])[2:] == nas[2:4], "Service Request short MAC invalid"
            s.ul = count + 1
            self.ics(ue, None)
            return
        self.nas(ue, nas)

    def nas(self, ue, raw):
        plain, ok = self.unprotect(ue, raw)
        protected = raw[0] >> 4 != 0
        if protected and not ok:
            log("[MME] NAS MAC verification FAILED"); self.dl_nas(ue, bytes([0x07, 0x44, 9])); return
        pd = plain[0] & 0xf
        if pd == 2: return self.esm(ue, plain)
        mtype = plain[1]
        if VERBOSE: log(f"[MME] NAS type {mtype:#x} protected={protected}")
        if mtype == 0x41: self.attach_request(ue, plain, protected)
        elif mtype == 0x53: self.auth_response(ue, plain)
        elif mtype == 0x5c: self.auth_failure(ue, plain)
        elif mtype == 0x5e: self.smc_complete(ue, plain)
        elif mtype == 0x5f: self.release(ue)
        elif mtype == 0x43:
            assert plain[4] & 0xf == 2 and plain[6] == 0xc2, "Attach Complete without Activate Default Bearer Accept"
            self.dl_nas(ue, self.protect(ue, bytes([0x07, 0x61, 0x43, 0x05, 0x80]) + b"Mock"))      # EMM Information
        elif mtype == 0x45: self.detach(ue, plain)
        elif mtype == 0x48: self.tau(ue, plain)
        elif mtype in (0x4a, 0x60, 0x51, 0x56): pass
        else: log(f"[MME] unhandled EMM message {mtype:#x}")

    def attach_request(self, ue, plain, protected):
        idlen = plain[3]; ident = plain[4:4 + idlen]
        if ident[0] & 7 == 1:
            digits = f"{ident[0] >> 4}" + "".join(f"{b & 0xf}{b >> 4:x}" for b in ident[1:])
            imsi = digits.rstrip("f")
            if imsi not in SUBS: self.dl_nas(ue, bytes([0x07, 0x44, 8])); return
            ue.imsi = imsi; ue.sec = Sec(); ue.bearers = {}
        elif not (protected and ue.imsi):
            self.dl_nas(ue, bytes([0x07, 0x55, 0x01])); return
        i = 4 + idlen
        i += 1 + plain[i]                               # UE network capability
        elen = struct.unpack(">H", plain[i:i + 2])[0]
        esm = plain[i + 2:i + 2 + elen]
        assert esm[2] == 0xd0, "Attach Request without PDN Connectivity Request"
        ue.pti = esm[1]
        ue.esm_flag = 0xd1 in esm[4:]
        if protected: self.ics(ue, "attach")
        else: self.send_auth(ue)

    def send_auth(self, ue, sqn=None):
        k, opc = (bytes.fromhex(x) for x in SUBS[ue.imsi])
        if sqn is None:
            SQN[0] += 32; sqn = SQN[0].to_bytes(6, "big")
        ue.rand = os.urandom(16)
        m = milenage(k, opc, ue.rand, sqn, b"\x80\x00")
        autn = xor(sqn, m["ak"]) + b"\x80\x00" + m["maca"]
        ue.xres = m["res"]
        ue.kasme = kdf(m["ck"] + m["ik"], 0x10, plmn_bytes(), autn[:6])
        self.dl_nas(ue, bytes([0x07, 0x52, 0x01]) + ue.rand + bytes([0x10]) + autn)

    def auth_response(self, ue, plain):
        if plain[3:3 + plain[2]] != ue.xres:
            log("[MME] RES mismatch -> Authentication Reject")
            self.dl_nas(ue, bytes([0x07, 0x54])); return
        s = ue.sec = Sec()
        s.kenc = kdf(ue.kasme, 0x15, b"\x01", b"\x02")[16:]
        s.kint = kdf(ue.kasme, 0x15, b"\x02", b"\x02")[16:]
        self.dl_nas(ue, self.protect(ue, bytes([0x07, 0x5d, 0x22, 0x01, 0x02, 0xa0, 0x20, 0xc1]), hdr=3))

    def auth_failure(self, ue, plain):
        if plain[2] == 21:
            auts = plain[5:19]
            k, opc = (bytes.fromhex(x) for x in SUBS[ue.imsi])
            sqn_ms = xor(auts[:6], milenage(k, opc, ue.rand, b"\0" * 6, b"\0\0")["akstar"])
            assert milenage(k, opc, ue.rand, sqn_ms, b"\0\0")["macs"] == auts[6:], "AUTS MAC-S invalid"
            log("[MME] SQN re-synchronisation, AUTS valid")
            self.send_auth(ue, (int.from_bytes(sqn_ms, "big") + 32).to_bytes(6, "big"))
        else:
            self.dl_nas(ue, bytes([0x07, 0x54]))

    def smc_complete(self, ue, plain):
        assert plain[2] == 0x23 and plain[4] & 7 == 3, "IMEISV missing in Security Mode Complete"
        if ue.esm_flag: self.dl_nas(ue, self.protect(ue, bytes([0x02, ue.pti, 0xd9])))
        else: self.ics(ue, "attach")

    def new_bearer(self, ue, ebi, apn):
        b = {"teid": struct.pack(">I", Mme.next_teid[0]), "ip": bytes([10, 45, 1, Mme.next_ip[0]]), "apn": apn}
        Mme.next_teid[0] += 1; Mme.next_ip[0] = Mme.next_ip[0] % 250 + 2
        ue.bearers[ebi] = b
        return b
    def act_default(self, ebi, pti, b):
        apn = bytes([len(b["apn"])]) + b["apn"]
        return bytes([ebi << 4 | 2, pti, 0xc1, 0x01, 0x09, len(apn)]) + apn + bytes([0x05, 0x01]) + b["ip"]
    def erab(self, ebi, b):
        return {"e-RAB-ID": ebi,
                "e-RABlevelQoSParameters": {"qCI": 9, "allocationRetentionPriority": {
                    "priorityLevel": 8, "pre-emptionCapability": "shall-not-trigger-pre-emption", "pre-emptionVulnerability": "not-pre-emptable"}},
                "transportLayerAddress": (int.from_bytes(ip4(UPF_ADDR), "big"), 32), "gTP-TEID": b["teid"]}

    def ics(self, ue, why):
        items = []
        if why == "attach":
            b = self.new_bearer(ue, 5, b"internet")
            if ue.tmsi: Mme.by_tmsi.pop(ue.tmsi, None)
            ue.tmsi = struct.pack(">I", Mme.next_tmsi[0]); Mme.next_tmsi[0] += 1
            Mme.by_tmsi[ue.tmsi] = ue
            esm = self.act_default(5, ue.pti, b)
            guti = bytes([0xf6]) + plmn_bytes() + bytes([0x00, 0x02, 0x01]) + ue.tmsi
            accept = bytes([0x07, 0x42, 0x01, 0x21, 0x06, 0x00]) + plmn_bytes() + TAC.to_bytes(2, "big") + \
                struct.pack(">H", len(esm)) + esm + bytes([0x50, 0x0b]) + guti
            e = self.erab(5, b); e["nAS-PDU"] = self.protect(ue, accept)
            items.append(e)
        else:
            items = [self.erab(ebi, b) for ebi, b in ue.bearers.items()]
        self.enc("initiatingMessage", 9, "reject", "InitialContextSetupRequest", self.ids(ue) + [
            (66, "reject", ("UEAggregateMaximumBitrate", {"uEaggregateMaximumBitRateDL": 1000000000, "uEaggregateMaximumBitRateUL": 1000000000})),
            (24, "reject", ("E-RABToBeSetupListCtxtSUReq", [{"id": 52, "criticality": "reject", "value": ("E-RABToBeSetupItemCtxtSUReq", i)} for i in items])),
            (107, "reject", ("UESecurityCapabilities", {"encryptionAlgorithms": (0x4000, 16), "integrityProtectionAlgorithms": (0x4000, 16)})),
            (73, "reject", ("SecurityKey", (0, 256)))])
        if why is None:
            pass

    def detach(self, ue, plain):
        if not plain[2] & 0x08: self.dl_nas(ue, self.protect(ue, bytes([0x07, 0x46])))
        ue.bearers = {}
        self.release(ue, ("nas", "detach"))

    def tau(self, ue, plain):
        self.dl_nas(ue, self.protect(ue, bytes([0x07, 0x49, 0x00])))
        self.release(ue)

    def esm(self, ue, plain):
        ebi, pti, t = plain[0] >> 4, plain[1], plain[2]
        if t == 0xda:
            assert plain[3] == 0x28 and plain[5:5 + plain[4]] == b"\x08internet", "ESM Information Response without APN"
            self.ics(ue, "attach")
        elif t == 0xd0:
            apn = plain[6:6 + plain[5]] if len(plain) > 5 and plain[4] == 0x28 else b"\x03ims"
            new = max(ue.bearers) + 1
            b = self.new_bearer(ue, new, apn[1:])
            e = self.erab(new, b); e["nAS-PDU"] = self.protect(ue, self.act_default(new, pti, b))
            self.enc("initiatingMessage", 5, "reject", "E-RABSetupRequest", self.ids(ue) + [
                (16, "reject", ("E-RABToBeSetupListBearerSUReq", [{"id": 17, "criticality": "reject", "value": ("E-RABToBeSetupItemBearerSUReq", e)}]))])
        elif t == 0xd2:
            linked = plain[3] & 0xf
            ue.bearers.pop(linked, None)
            self.enc("initiatingMessage", 7, "reject", "E-RABReleaseCommand", self.ids(ue) + [
                (33, "ignore", ("E-RABList", [{"id": 35, "criticality": "ignore", "value": ("E-RABItem", {"e-RAB-ID": linked, "cause": ("nas", "normal-release")})}])),
                (26, "ignore", ("NAS-PDU", self.protect(ue, bytes([linked << 4 | 2, pti, 0xcd, 0x24]))))])
        elif t == 0xd4:
            self.dl_nas(ue, self.protect(ue, bytes([0x02, pti, 0xd5, 0x20])))
        elif t in (0xc2, 0xce, 0xc6, 0xca):
            pass
        else:
            log(f"[MME] unhandled ESM message {t:#x}")

# ============================================================================= user plane
class Upf(asyncio.DatagramProtocol):
    tunnels = {}
    def connection_made(self, transport): self.t = transport
    def datagram_received(self, data, addr):
        if len(data) < 8 or data[1] != 0xff: return
        off = 8
        qfi = None
        if data[0] & 0x07:
            off = 12; nxt = data[11]
            while nxt:
                l = data[off] * 4
                if nxt == 0x85: qfi = data[off + 2] & 0x3f
                nxt = data[off + l - 1]; off += l
        ip = bytearray(data[off:])
        if len(ip) < 28 or ip[9] != 1 or ip[20] != 8: return
        ip[12:16], ip[16:20] = ip[16:20], ip[12:16]
        ip[20] = 0
        ip[22:24] = b"\0\0"
        s = sum(struct.unpack(f">{(len(ip) - 20) // 2}H", bytes(ip[20:20 + (len(ip) - 20) // 2 * 2])))
        while s >> 16: s = (s & 0xffff) + (s >> 16)
        ip[22:24] = struct.pack(">H", ~s & 0xffff)
        teid = Upf.tunnels.get(bytes(data[4:8]))
        if teid is None:
            log(f"[UPF] uplink packet on unknown TEID {data[4:8].hex()}"); return
        if VERBOSE: log(f"[UPF] ICMP echo on TEID {data[4:8].hex()} qfi={qfi} -> reply on {teid.hex()}")
        self.t.sendto(bytes([0x30, 0xff]) + struct.pack(">H", len(ip)) + teid + bytes(ip), (addr[0], 2152))

async def main():
    global UPF_ADDR, VERBOSE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bind", default="127.0.0.5", help="address for the NGAP / S1AP TCP listeners")
    ap.add_argument("--gtp", default="127.0.0.7", help="address of the GTP-U echo responder")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    UPF_ADDR, VERBOSE = a.gtp, a.verbose
    loop = asyncio.get_running_loop()
    amf = await asyncio.start_server(lambda r, w: Amf(r, w).loop(), a.bind, 38412)
    mme = await asyncio.start_server(lambda r, w: Mme(r, w).loop(), a.bind, 36412)
    await loop.create_datagram_endpoint(Upf, local_addr=(a.gtp, 2152))
    log(f"mock core ready: NGAP tcp://{a.bind}:38412, S1AP tcp://{a.bind}:36412, GTP-U udp://{a.gtp}:2152")
    async with amf, mme:
        await asyncio.gather(amf.serve_forever(), mme.serve_forever())

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
