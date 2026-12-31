#!/usr/bin/env python3
"""
KillerComps draw verifier (Python, standard library only).

Checks a KillerComps prize draw from its evidence bundle, without trusting
KillerComps for anything. Every check is recalculated here from the raw files;
nothing in the bundle that says "verified" is believed.

    python3 verify.py                     # the folder this script is in
    python3 verify.py path/to/bundle.zip  # or a downloaded bundle, unopened
    python3 verify.py path/to/folder --online

Offline (the default) it checks everything that needs no network:
  - the entry list, the seed and the lock file are the ones committed,
  - the lock was timestamped by an independent certificate authority
    (RFC 3161: DigiCert, Sectigo) BEFORE the drand round that decided it was
    published: signature, certificate chain to a pinned root, and time,
  - the drand randomness is the hash of drand's signature,
  - the winner follows from the seed and the randomness by the stated formula.

--online adds: drand's answer from two separate relays, drand's BLS signature
(if the py_ecc package is installed), and the public GitHub copy of every lock.

Get the bundle from the competition's proof page ("Download evidence bundle"),
https://killercomps.com/verify/draw/<competition>, or build one from the
files on https://github.com/Killercomps/draw-proofs.
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# What a lock commits to
# ---------------------------------------------------------------------------

ALGORITHM_V1 = (
    "final_hmac = HMAC-SHA256(key = server_seed, message = drand_randomness); "
    "winner_index = int(first 15 hex of final_hmac, 16) mod entry_count; "
    "winner = entries[winner_index] (0-based, entries in the locked order)"
)

# drand's default chain (League of Entropy). From https://api.drand.sh/info
DRAND_CHAINS = {
    "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce": {
        "genesis": 1595431050,
        "period": 30,
        "scheme": "pedersen-bls-chained",
        "public_key": "868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31",
    },
}
DRAND_RELAYS = ["https://api.drand.sh", "https://drand.cloudflare.com"]

# Trust anchors for the RFC 3161 receipts: SHA-256 of each root's public key
# (SubjectPublicKeyInfo). Check them yourself against the roots the CAs publish:
#   openssl x509 -in root.pem -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum
TSA_ROOTS = {
    "59df317bfa9f4f0ab7ca514d7772296aa2c765b87664d08b96e57399e364729c": "DigiCert Trusted Root G4",
    "a4db8668c6796ebf476ddc5ace453a9260dbd4dbb09f51ecec9a839003824795": "Sectigo Public Time Stamping Root R46",
}
TSA_DEFAULT_ACCURACY = 1.0  # seconds, when a receipt states none

OTS_MAGIC = bytes.fromhex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294")
OTS_PENDING = "83dfe30d2ef90c8e"
OTS_CALENDARS = ["alice.btc.calendar.opentimestamps.org", "bob.btc.calendar.opentimestamps.org",
                 "finney.calendar.eternitywall.com", "btc.calendar.catallaxy.com"]

GITHUB_TREE = "https://api.github.com/repos/Killercomps/draw-proofs/git/trees/main?recursive=1"

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

VERIFIED, FAILED, UNABLE, PENDING, INFO = "VERIFIED", "FAILED", "UNABLE TO VERIFY", "PENDING", "NOTE"
results = []

def report(status, name, detail=""):
    results.append((status, name))
    mark = {VERIFIED: "[ OK ]", FAILED: "[FAIL]", UNABLE: "[ ?? ]", PENDING: "[WAIT]", INFO: "[note]"}[status]
    print(f"{mark} {name}" + (f"\n         {detail}" if detail else ""))

def check(ok, name, detail=""):
    report(VERIFIED if ok else FAILED, name, detail)
    return ok

def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

# ---------------------------------------------------------------------------
# Minimal DER reader (for the RFC 3161 receipts)
# ---------------------------------------------------------------------------

def node(b, at=0, limit=None):
    limit = len(b) if limit is None else limit
    if at + 2 > limit:
        raise ValueError("DER: truncated")
    tag, ln, cs = b[at], b[at + 1], at + 2
    if tag & 0x1F == 0x1F:
        raise ValueError("DER: high tag number")
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or cs + n > limit:
            raise ValueError("DER: bad length")
        ln = int.from_bytes(b[cs:cs + n], "big")
        cs += n
    end = cs + ln
    if end > limit:
        raise ValueError("DER: content runs past its parent")
    return (tag, at, cs, end)

def kids(b, n):
    out, at = [], n[2]
    while at < n[3]:
        c = node(b, at, n[3])
        out.append(c)
        at = c[3]
    return out

def expect(b, n, tag):
    if n[0] != tag:
        raise ValueError(f"DER: expected tag {tag:#x}, found {n[0]:#x}")
    return kids(b, n)

def raw(b, n):
    return b[n[1]:n[3]]

def content(b, n):
    return b[n[2]:n[3]]

def oid(b, n):
    if n[0] != 0x06:
        raise ValueError("DER: expected an OID")
    c = content(b, n)
    first = c[0]
    parts = [min(first // 40, 2), first - 80 if first >= 80 else first % 40]
    v = 0
    for ch in c[1:]:
        v = (v << 7) | (ch & 0x7F)
        if not ch & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))

def der_time(b, n):
    s = content(b, n).decode("ascii")
    if n[0] == 0x17:  # UTCTime
        y = int(s[0:2])
        dt = datetime.strptime(("20" if y < 50 else "19") + s[:12], "%Y%m%d%H%M%S")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    if n[0] == 0x18:  # GeneralizedTime
        main, frac = s.rstrip("Z"), ""
        if "." in main:
            main, frac = main.split(".", 1)
        dt = datetime.strptime(main, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        return dt.timestamp() + (float("0." + frac) if frac else 0.0)
    raise ValueError("DER: unreadable time")

HASHES = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
RSA_SIGS = {
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}
OID_RSA = "1.2.840.113549.1.1.1"
DIGEST_INFO = {  # DER DigestInfo prefixes, with and without NULL parameters
    "sha256": [bytes.fromhex("3031300d060960864801650304020105000420"), bytes.fromhex("302f300b0609608648016503040201" "0420")],
    "sha384": [bytes.fromhex("3041300d060960864801650304020205000430"), bytes.fromhex("303f300b0609608648016503040202" "0430")],
    "sha512": [bytes.fromhex("3051300d060960864801650304020305000440"), bytes.fromhex("304f300b0609608648016503040203" "0440")],
}
EKU_TIMESTAMPING = bytes.fromhex("06082b06010505070308")

def rsa_verify(data, sig, spki, hname):
    """RSASSA-PKCS1-v1_5, by hand: sig^e mod n must be the padded DigestInfo of data."""
    if hname not in DIGEST_INFO:
        return False
    s = kids(spki, node(spki))
    if oid(spki, kids(spki, s[0])[0]) != OID_RSA:
        return False
    bits = content(spki, s[1])[1:]
    k = kids(bits, node(bits))
    n = int.from_bytes(content(bits, k[0]), "big")
    e = int.from_bytes(content(bits, k[1]), "big")
    klen = (n.bit_length() + 7) // 8
    if len(sig) != klen:
        return False
    m = pow(int.from_bytes(sig, "big"), e, n).to_bytes(klen, "big")
    h = hashlib.new(hname, data).digest()
    for prefix in DIGEST_INFO[hname]:
        t = prefix + h
        if klen < len(t) + 11:
            continue
        if hmac.compare_digest(m, b"\x00\x01" + b"\xff" * (klen - len(t) - 3) + b"\x00" + t):
            return True
    return False

def read_cert(c):
    cert = expect(c, node(c), 0x30)
    tbs = expect(c, cert[0], 0x30)
    i = 1 if tbs[0][0] == 0xA0 else 0
    validity = kids(c, tbs[i + 3])
    out = {
        "raw": c,
        "tbs": raw(c, cert[0]),
        "serial": content(c, tbs[i]).lstrip(b"\x00"),
        "issuer": raw(c, tbs[i + 2]),
        "subject": raw(c, tbs[i + 4]),
        "spki": raw(c, tbs[i + 5]),
        "not_before": der_time(c, validity[0]),
        "not_after": der_time(c, validity[1]),
        "sig_hash": RSA_SIGS.get(oid(c, kids(c, cert[1])[0]), "unsupported"),
        "sig": content(c, cert[2])[1:],
        "timestamping": False,
        "ski": None,
        "cn": "?",
    }
    for rdn in kids(c, tbs[i + 4]):
        for atv in kids(c, rdn):
            p = kids(c, atv)
            if oid(c, p[0]) == "2.5.4.3":
                out["cn"] = content(c, p[1]).decode("utf-8", "replace")
    for n in tbs[i + 6:]:
        if n[0] != 0xA3:
            continue
        for ext in kids(c, kids(c, n)[0]):
            p = kids(c, ext)
            value = content(c, p[-1])
            o = oid(c, p[0])
            if o == "2.5.29.37":
                out["timestamping"] = EKU_TIMESTAMPING in value
            elif o == "2.5.29.14":
                out["ski"] = content(value, node(value))
    return out

def verify_tsr(tsr, digest_hex):
    """Check an RFC 3161 TimeStampResp from scratch. Returns a dict; raises on any failure."""
    b = tsr
    resp = expect(b, node(b), 0x30)
    status = expect(b, resp[0], 0x30)
    if int.from_bytes(content(b, status[0]), "big") not in (0, 1):
        raise ValueError("the authority did not grant the timestamp")
    ci = expect(b, resp[1], 0x30)
    if oid(b, ci[0]) != "1.2.840.113549.1.7.2":
        raise ValueError("token is not SignedData")
    sd = expect(b, kids(b, ci[1])[0], 0x30)
    encap = expect(b, sd[2], 0x30)
    if oid(b, encap[0]) != "1.2.840.113549.1.9.16.1.4":
        raise ValueError("token does not carry a TSTInfo")
    tst_bytes = content(b, kids(b, encap[1])[0])

    certs, signer_infos = [], None
    for n in sd[3:]:
        if n[0] == 0xA0:
            certs = [read_cert(raw(b, c)) for c in kids(b, n) if c[0] == 0x30]
        elif n[0] == 0x31:
            signer_infos = kids(b, n)
    if not signer_infos:
        raise ValueError("token has no signer")

    t = tst_bytes
    tst = expect(t, node(t), 0x30)
    imprint = expect(t, tst[2], 0x30)
    if oid(t, kids(t, imprint[0])[0]) != "2.16.840.1.101.3.4.2.1":
        raise ValueError("the receipt does not use SHA-256")
    if not hmac.compare_digest(content(t, imprint[1]).hex(), digest_hex.lower()):
        raise ValueError("the receipt is for a different file")
    gen_time = der_time(t, tst[4])
    accuracy = TSA_DEFAULT_ACCURACY
    for n in tst[5:]:
        if n[0] == 0x30:
            acc = 0.0
            for a in kids(t, n):
                v = int.from_bytes(content(t, a), "big")
                acc += {0x02: v, 0x80: v / 1000, 0x81: v / 1e6}.get(a[0], 0)
            accuracy = acc if acc > 0 else TSA_DEFAULT_ACCURACY

    si = expect(b, signer_infos[0], 0x30)
    sid = si[1]
    digest_alg = HASHES.get(oid(b, kids(b, si[2])[0]))
    if si[3][0] != 0xA0:
        raise ValueError("signer has no signed attributes")
    attrs_node = si[3]
    signed_attrs = b"\x31" + raw(b, attrs_node)[1:]
    sig_alg = oid(b, kids(b, si[4])[0])
    signature = content(b, si[5])
    hash_fn = digest_alg if sig_alg == OID_RSA else RSA_SIGS.get(sig_alg)
    if not digest_alg or not hash_fn:
        raise ValueError(f"unsupported signature algorithm {sig_alg}")

    md = ct = None
    for attr in kids(b, attrs_node):
        p = kids(b, attr)
        val = kids(b, p[1])[0]
        o = oid(b, p[0])
        if o == "1.2.840.113549.1.9.4":
            md = content(b, val).hex()
        elif o == "1.2.840.113549.1.9.3":
            ct = oid(b, val)
    if ct != "1.2.840.113549.1.9.16.1.4" or md is None or not hmac.compare_digest(hashlib.new(digest_alg, tst_bytes).hexdigest(), md):
        raise ValueError("the signed attributes do not match the timestamp")

    signer = None
    if sid[0] == 0x30:
        p = kids(b, sid)
        issuer, serial = raw(b, p[0]), content(b, p[1]).lstrip(b"\x00")
        signer = next((c for c in certs if c["issuer"] == issuer and c["serial"] == serial), None)
    elif sid[0] == 0x80:
        ski = content(b, sid)
        signer = next((c for c in certs if c["ski"] == ski), None)
    if not signer:
        raise ValueError("the signing certificate is not in the receipt")
    if not rsa_verify(signed_attrs, signature, signer["spki"], hash_fn):
        raise ValueError("the authority's signature does not match")
    if not signer["timestamping"]:
        raise ValueError("the signing certificate is not for timestamping")

    cur, root = signer, None
    for _ in range(6):
        if not (cur["not_before"] <= gen_time <= cur["not_after"]):
            raise ValueError(f"certificate '{cur['cn']}' was not valid at the stamped time")
        pin = hashlib.sha256(cur["spki"]).hexdigest()
        if pin in TSA_ROOTS:
            root = TSA_ROOTS[pin]
            break
        nxt = next((c for c in certs if c["subject"] == cur["issuer"] and c["raw"] != cur["raw"]
                    and rsa_verify(cur["tbs"], cur["sig"], c["spki"], cur["sig_hash"])), None)
        if not nxt:
            raise ValueError("the certificate chain does not reach a trusted root")
        cur = nxt
    if not root:
        raise ValueError("the certificate chain does not reach a trusted root")

    return {"time": gen_time, "accuracy": accuracy, "signer": signer["cn"], "root": root}

def ots_stamps(b, digest_hex):
    """Walk an .ots receipt from the file's digest to each calendar's pending stamp.

    Each calendar branch prepends its own clock (4-byte unix time) before the
    commitment it keeps, so the stamp carries the calendar's time. Returns
    (digest_matches, [ {calendar, time, commitment} ]).
    """
    i = [0]

    def need(n):
        if i[0] + n > len(b):
            raise ValueError("truncated .ots")

    def varuint():
        v = s = 0
        while True:
            need(1)
            c = b[i[0]]
            i[0] += 1
            v += (c & 0x7F) << s
            s += 7
            if not c & 0x80:
                return v

    def varbytes():
        n = varuint()
        need(n)
        o = b[i[0]:i[0] + n]
        i[0] += n
        return o

    if b[:len(OTS_MAGIC)] != OTS_MAGIC:
        raise ValueError("not an OpenTimestamps file")
    i[0] = len(OTS_MAGIC)
    if varuint() != 1:
        raise ValueError("unknown .ots version")
    need(33)
    if b[i[0]] != 0x08:
        raise ValueError(".ots is not over a sha256 digest")
    digest = b[i[0] + 1:i[0] + 33].hex()
    i[0] += 33
    if digest != digest_hex:
        return False, []
    stamps = []

    def walk(msg, t):
        while True:
            need(1)
            tag = b[i[0]]
            i[0] += 1
            if tag == 0xFF:
                walk(msg, t)
                continue
            if tag == 0x00:
                need(8)
                kind = b[i[0]:i[0] + 8].hex()
                i[0] += 8
                payload = varbytes()
                if kind == OTS_PENDING:
                    j = n = s = 0
                    while True:
                        c = payload[j]
                        j += 1
                        n += (c & 0x7F) << s
                        s += 7
                        if not c & 0x80:
                            break
                    stamps.append({"calendar": payload[j:j + n].decode("utf-8", "replace"), "time": t, "commitment": msg.hex()})
                return
            if tag in (0xF0, 0xF1):
                arg = varbytes()
                if tag == 0xF1 and len(arg) == 4:
                    t = int.from_bytes(arg, "big")
                msg = msg + arg if tag == 0xF0 else arg + msg
                continue
            if tag == 0x08:
                msg = hashlib.sha256(msg).digest()
                continue
            if tag == 0x02:
                msg = hashlib.sha1(msg).digest()
                continue
            if tag == 0x03:
                msg = hashlib.new("ripemd160", msg).digest()
                continue
            if tag == 0xF2:
                msg = msg[::-1]
                continue
            if tag == 0xF3:
                msg = msg.hex().encode()
                continue
            raise ValueError(f"unsupported .ots op {tag:#x}")

    walk(bytes.fromhex(digest), None)
    return True, stamps


def calendar_holds(stamp):
    """True: the calendar holds it (in Bitcoin, or pending). False: it never made it. None: could not ask."""
    from urllib.parse import urlparse
    import urllib.error
    host = urlparse(stamp["calendar"]).hostname or ""
    if host not in OTS_CALENDARS:
        return False, f"{host} is not a known public calendar"
    req = urllib.request.Request(f"https://{host}/timestamp/{stamp['commitment']}",
                                 headers={"Accept": "application/vnd.opentimestamps.v1", "User-Agent": "killercomps-draw-verifier"})
    try:
        with urllib.request.urlopen(req, timeout=15):
            return True, "in Bitcoin"
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        if e.code == 404 and "pending" in body.lower():
            return True, "pending, awaiting Bitcoin"
        return False, f"HTTP {e.code} {body.strip()[:60]}"
    except Exception:  # noqa: BLE001
        return None, f"{host} unreachable"


# ---------------------------------------------------------------------------
# Loading the bundle
# ---------------------------------------------------------------------------

def load_bundle(path):
    files = {}
    if os.path.isfile(path) and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if not name.endswith("/"):
                    files[os.path.basename(name)] = z.read(name)
    else:
        for name in os.listdir(path):
            full = os.path.join(path, name)
            if os.path.isfile(full):
                with open(full, "rb") as f:
                    files[name] = f.read()
    return files

def get_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "killercomps-draw-verifier", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))

# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Verify a KillerComps draw from its evidence bundle.")
    ap.add_argument("bundle", nargs="?", default=os.path.dirname(os.path.abspath(__file__)),
                    help="bundle folder or .zip (default: this script's folder)")
    ap.add_argument("--online", action="store_true", help="also ask drand and GitHub")
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - older Pythons, odd consoles
        pass

    files = load_bundle(a.bundle)
    if "lock.json" not in files or "entries.json" not in files:
        print("This does not look like a draw bundle: lock.json and entries.json are needed.")
        return 2

    lock_bytes, entries_bytes = files["lock.json"], files["entries.json"]
    lock = json.loads(lock_bytes)
    entries = json.loads(entries_bytes)
    result = json.loads(files["result.json"]) if "result.json" in files else None
    beacon = json.loads(files["drand-beacon.json"]) if "drand-beacon.json" in files else None
    history = json.loads(files["history.json"]) if "history.json" in files else None
    lock_hash = hashlib.sha256(lock_bytes).hexdigest()

    print(f"\n{lock.get('title')}  (competition {lock.get('competition_id')}, {lock.get('site')})")
    print(f"Lock {lock_hash[:16]}...  locked {lock.get('locked_at')}  {lock.get('entry_count')} entries  drand round {lock.get('drand_round')}\n")

    # 1. Entry list
    print("1. The entry list")
    check(hashlib.sha256(entries_bytes).hexdigest() == lock.get("entries_hash"),
          "The entry list is exactly the one locked (its SHA-256 matches the lock)")
    check(len(entries) == lock.get("entry_count"), "It has the number of entries the lock states", f"{len(entries)} entries")
    numbers = [e[0] for e in entries]
    check(len(set(numbers)) == len(numbers), "No ticket number appears twice")

    # 2. Algorithm
    print("\n2. The rules")
    check(lock.get("algorithm") == ALGORITHM_V1, "The lock names the winner formula this script checks (version 1)")

    # 3. Timing: drand round and the independent timestamps
    print("\n3. The lock came before the random number")
    chain = DRAND_CHAINS.get(lock.get("drand_chain_hash"))
    round_at = None
    if chain:
        round_at = chain["genesis"] + (int(lock["drand_round"]) - 1) * chain["period"]
        stated = lock.get("drand_round_expected_at")
        if stated:
            st = datetime.strptime(stated, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
            check(abs(st - round_at) < 1, "The lock states the true publish time of its drand round", iso(round_at))
        else:
            report(INFO, "drand round publish time (from drand's own schedule)", iso(round_at))
    else:
        report(UNABLE, "drand chain is not one this script knows", str(lock.get("drand_chain_hash")))

    receipts = {n.split(".")[-2]: b for n, b in files.items() if n.startswith("lock.json.") and n.endswith(".tsr")}
    earliest = None
    if not receipts:
        report(UNABLE, "No RFC 3161 timestamp receipt in this bundle",
               "Locks taken before 31 Dec 2026 have none; their timing evidence is the OpenTimestamps calendars and "
               "GitHub's push log (run with --online to ask the calendars).")
    for provider, tsr in sorted(receipts.items()):
        try:
            v = verify_tsr(tsr, lock_hash)
        except Exception as e:  # noqa: BLE001 - any failure is a failure
            check(False, f"{provider}: timestamp receipt is valid", str(e))
            continue
        check(True, f"{provider}: timestamp receipt is valid, signed by {v['signer']}",
              f"chains to {v['root']}; stamped {iso(v['time'])} (±{v['accuracy']:g}s)")
        if round_at is not None:
            if v["time"] + v["accuracy"] < round_at:
                gap = round_at - v["time"]
                check(True, f"{provider}: the lock existed {gap:.0f}s before the random number was published")
                earliest = v["time"] if earliest is None else min(earliest, v["time"])
            else:
                check(False, f"{provider}: stamped before the random number was published",
                      f"stamped {iso(v['time'])}, round {iso(round_at)}")
    if "lock.json.ots" in files and round_at is not None:
        try:
            matches, stamps = ots_stamps(files["lock.json.ots"], lock_hash)
        except Exception as e:  # noqa: BLE001
            matches, stamps = None, []
            check(False, "OpenTimestamps receipt can be read", str(e))
        if matches is False:
            check(False, "OpenTimestamps receipt is for this lock file")
        for s in stamps:
            host = s["calendar"].split("//")[-1]
            when = f"its clock: {iso(s['time'])}" if s["time"] else "no clock in the stamp"
            if not a.online:
                report(INFO, f"OpenTimestamps calendar {host} stamp, {when}", "run with --online to ask the calendar to confirm it")
                continue
            held, why = calendar_holds(s)
            if held is None:
                report(UNABLE, f"OpenTimestamps calendar {host} holds the stamp", why)
                continue
            check(held, f"OpenTimestamps calendar {host} holds the stamp ({why}), {when}")
            if held and s["time"] and s["time"] < round_at:
                earliest = s["time"] if earliest is None else min(earliest, s["time"])

    if receipts or (a.online and "lock.json.ots" in files):
        if round_at is not None:
            check(earliest is not None, "An independent authority confirms the lock existed before the random number",
                  f"earliest independent time {iso(earliest)}, round {iso(round_at)}" if earliest else "")

    # 4. Result
    if not result:
        print("\n4. The result")
        report(PENDING, "No result yet: the draw has not happened, so the seed is still secret")
        return summary(lock_hash)

    print("\n4. The secret seed")
    check(result.get("commitment_hash") == lock_hash, "The result was drawn from this lock")
    check(hashlib.sha256(result["server_seed"].encode()).hexdigest() == lock.get("server_seed_hash"),
          "The revealed seed is the one fixed before the draw (its SHA-256 matches the lock)")

    print("\n5. The random number (drand)")
    randomness = result.get("drand_randomness")
    check(int(result.get("drand_round", 0)) == int(lock["drand_round"]), "The draw used the round the lock named")
    if beacon:
        check(int(beacon.get("round", 0)) == int(lock["drand_round"]) and beacon.get("randomness") == randomness,
              "drand's published beacon for that round gives this randomness")
        sig = beacon.get("signature")
        if sig:
            check(hashlib.sha256(bytes.fromhex(sig)).hexdigest() == randomness,
                  "The randomness is the SHA-256 of drand's signature (it cannot be chosen)")
            bls_check(beacon, lock)
    else:
        report(UNABLE, "No drand beacon in this bundle", "Run with --online to ask drand.")
    if a.online:
        online_drand(lock, randomness)

    print("\n6. The winner")
    final_hmac = hmac.new(result["server_seed"].encode(), randomness.encode(), hashlib.sha256).hexdigest()
    check(final_hmac == result.get("final_hmac"), "HMAC-SHA256(seed, randomness) reproduces", final_hmac)
    index = int(final_hmac[:15], 16) % len(entries)
    check(index == result.get("winner_index"), "The winning position reproduces",
          f"int({final_hmac[:15]}, 16) mod {len(entries)} = {index} (counting from 0)")
    check(entries[index][0] == result.get("winning_ticket"), "The winning ticket is the entry at that position",
          f"ticket #{entries[index][0]}")

    print("\n7. Every lock for this competition")
    if history:
        drawn = [h for h in history if h.get("status") == "drawn"]
        check(len(drawn) == 1 and drawn[0].get("commitment_hash") == lock_hash,
              "Exactly one lock drew, and it is this one", f"{len(history)} lock(s) in total")
        for h in history:
            if h.get("status") == "void":
                report(INFO, f"Lock {h.get('id')} was voided in public", str(h.get("void_reason")))
    else:
        report(UNABLE, "No lock history in this bundle")
    if a.online:
        online_github(lock, history)

    return summary(lock_hash)

def bundled_lib_intact(lib):
    """Every py_ecc file in lib/ must match the SHA-256 in its published RECORD, and nothing extra."""
    import base64
    record = os.path.join(lib, "py_ecc-8.0.0.dist-info", "RECORD")
    if not os.path.isfile(record):
        return False, "no RECORD for the bundled py_ecc"
    listed = {}
    with open(record, encoding="utf-8") as f:
        for row in f:
            parts = row.strip().split(",")
            if len(parts) >= 2 and parts[0].startswith("py_ecc/") and parts[1].startswith("sha256="):
                listed[parts[0]] = parts[1][7:]
    for path, want in listed.items():
        full = os.path.join(lib, *path.split("/"))
        if not os.path.isfile(full):
            return False, f"bundled py_ecc is missing {path}"
        with open(full, "rb") as f:
            got = base64.urlsafe_b64encode(hashlib.sha256(f.read()).digest()).rstrip(b"=").decode()
        if got != want:
            return False, f"bundled py_ecc file {path} does not match its RECORD"
    for root, _dirs, names in os.walk(os.path.join(lib, "py_ecc")):
        for name in names:
            if name.endswith(".py"):
                rel = os.path.relpath(os.path.join(root, name), lib).replace(os.sep, "/")
                if rel not in listed:
                    return False, f"bundled py_ecc has an extra file {rel}"
    return True, f"{len(listed)} files match py_ecc 8.0.0's RECORD"


def load_bls():
    """py_ecc's G2Basic: installed if present, else the copy bundled in lib/ (checked first)."""
    try:
        from py_ecc.bls import G2Basic  # type: ignore
        return G2Basic, "installed py_ecc"
    except Exception:  # noqa: BLE001
        pass
    lib = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")
    if not os.path.isdir(lib):
        return None, "needs: pip install py_ecc"
    ok, why = bundled_lib_intact(lib)
    if not ok:
        return None, why
    for name in [m for m in sys.modules if m == "py_ecc" or m.startswith("py_ecc.")]:
        del sys.modules[name]
    sys.path.append(lib)  # last: anything installed wins
    try:
        from py_ecc.bls import G2Basic  # type: ignore
        return G2Basic, f"bundled py_ecc 8.0.0, {why}"
    except Exception as e:  # noqa: BLE001
        return None, f"bundled py_ecc did not load: {e}"


def bls_check(beacon, lock):
    chain = DRAND_CHAINS.get(lock.get("drand_chain_hash"))
    prev = beacon.get("previous_signature")
    G2Basic, source = load_bls()
    if G2Basic is None:
        report(UNABLE, "drand's BLS signature", source + ". The randomness is still checked against drand's own servers with --online.")
        return
    if not chain or not prev:
        report(UNABLE, "drand's BLS signature", "no chain key or previous signature")
        return
    msg = hashlib.sha256(bytes.fromhex(prev) + int(beacon["round"]).to_bytes(8, "big")).digest()
    ok = G2Basic.Verify(bytes.fromhex(chain["public_key"]), msg, bytes.fromhex(beacon["signature"]))
    check(ok, "drand's BLS signature is valid for drand's public key (League of Entropy)",
          f"checked with {source}; proves the random number is genuinely drand's, without asking anyone")

def online_drand(lock, randomness):
    agree = 0
    for relay in DRAND_RELAYS:
        try:
            b = get_json(f"{relay}/{lock['drand_chain_hash']}/public/{lock['drand_round']}")
            if check(b.get("randomness") == randomness, f"drand relay {relay} gives the same randomness"):
                agree += 1
        except Exception as e:  # noqa: BLE001
            report(UNABLE, f"drand relay {relay}", str(e))

def online_github(lock, history):
    try:
        tree = get_json(GITHUB_TREE)
    except Exception as e:  # noqa: BLE001
        report(UNABLE, "GitHub copy of the locks", str(e))
        return
    import re
    ids = sorted({int(m.group(1)) for t in tree.get("tree", [])
                  for m in [re.search(r"lock-(\d+)\.json$", t.get("path", ""))] if m})
    mine = [h.get("id") for h in (history or [])]
    missing = [i for i in mine if i not in ids]
    check(not missing, "Every lock for this competition is on GitHub", f"missing: {missing}" if missing else "")
    if ids:
        gaps = [i for i in range(1, max(ids) + 1) if i not in ids]
        check(not gaps, f"KillerComps' public lock record has no gaps (locks 1 to {max(ids)})",
              f"missing lock numbers: {gaps}" if gaps else "")

def summary(lock_hash):
    failed = [n for s, n in results if s == FAILED]
    unable = [n for s, n in results if s == UNABLE]
    print("\n" + "=" * 72)
    if failed:
        print(f"RESULT: {len(failed)} check(s) FAILED. Do not treat this draw as verified.")
        for n in failed:
            print(f"  - {n}")
        return 1
    print("RESULT: every check that could be run passed.")
    print("The winner follows, by a fixed public formula, from an entry list and seed that were")
    print("locked in advance and a random number nobody could know or choose in advance.")
    if unable:
        print(f"{len(unable)} check(s) could not be run here (see [ ?? ] above); none failed.")
    print("=" * 72)
    return 0

if __name__ == "__main__":
    sys.exit(main())
