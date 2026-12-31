# KillerComps draw proofs

Every KillerComps main-prize draw is **locked before it is drawn**. This repository is a public, independent copy of those locks and their results, plus a verifier you can run yourself.

## How a draw works

1. **Lock.** When a competition's draw is due, entries close and every eligible entry is frozen, in draw order, into a public list. The draw is tied to a [drand](https://drand.love) round that **has not been published yet**: about two minutes away for a scheduled draw, under a minute for a draw on our live show. The lock file records:
   - the hash of the entry list,
   - the hash of the server seed (published on the competition page since the day it opened),
   - the drand round number.

   The lock is published on the site and copied here straight away.
2. **Draw.** When that drand round comes out, the winner is
   `int(first 15 hex of HMAC-SHA256(key = server_seed, message = drand_randomness), 16) mod entry_count`,
   counting from 0 down the locked list. Nothing else goes in.
3. **Result.** The seed is revealed and the result file is copied here.

Nobody can predict a drand round before it is published, and that includes KillerComps. With the list, the seed and the round all fixed in advance, there is nothing left to choose.

## What is in this repo

```
draws/YYYY/MM/<id>-<competition>/
  lock-<n>.json                 the lock, byte for byte as hashed
  lock-<n>.json.digicert.tsr    RFC 3161 timestamp of the lock, signed by DigiCert (from 31 Dec 2026)
  lock-<n>.json.sectigo.tsr     RFC 3161 timestamp of the lock, signed by Sectigo (from 31 Dec 2026)
  lock-<n>.json.ots             OpenTimestamps proof of the lock (Bitcoin)
  result-<n>.json               the result: revealed seed, randomness, winning index and ticket
```

There are no names or personal details here. The repo is permanent, so it only holds hashes and numbers. The entry list, with each entry's ticket number and the short public name shown on the site, is published on the competition's proof page. Its hash is in the lock file here, so you can check that the list on the site is the one that was locked.

Locks are numbered in the order they are taken, across every competition, and every one is published here, so the record runs from lock 1 with none missing. A lock can be **voided**, for example when a late entry arrives after it was taken. A voided lock is not deleted. It stays here and on the proof page with the reason, and a new lock is taken.

## Check a draw yourself

**The evidence bundle (easiest, works offline):** every proof page has an *Evidence bundle (.zip)* button. It holds the lock, the entry list, the result, drand's beacon, the timestamp receipts, every lock the competition has had, and `verify.py`:

```
python3 verify.py killercomps-draw-308-evidence.zip
python3 verify.py killercomps-draw-308-evidence.zip --online   # also asks drand, the calendars and GitHub
```

Python 3.8+, standard library only. Or upload the zip to ChatGPT or Claude and ask it to *"unzip this, run verify.py, and tell me in plain English whether this draw was fair"*. The bundle also carries `lib/`: py_ecc 8.0.0, unmodified, so verify.py checks drand's BLS signature with nothing to install. verify.py checks every file in `lib/` against py_ecc's own RECORD hashes before it uses any of them; an installed py_ecc is used first if there is one.

**In a browser:** open `index.html` (or the GitHub Pages copy of it) and paste the competition's proof page link. It runs locally with Web Crypto.

**With Node 18+:**

```
node verify.mjs https://killercomps.com/verify/draw/<competition>
```

or, without trusting the site for anything except the entry list:

```
node verify.mjs --lock draws/…/lock-12.json --result draws/…/result-12.json \
                --entries https://killercomps.com/verify/draw/<competition>/lock-entries/<hash>.json
```

The verifiers check that:

- the lock file's hash matches the one in the result,
- the entry list's hash matches the one in the lock,
- the revealed seed matches the hash committed before the draw,
- the drand randomness matches drand's own beacon (fetched from two separate relays, or from the bundle), and is the SHA-256 of drand's signature,
- the lock names the algorithm the verifier runs, and the true time of its drand round,
- the lock existed **before** its drand round was published (see below). The lock's `locked_at` is our note and is shown, but proves nothing by itself,
- the HMAC, the winning index and the winning ticket all reproduce,
- (`verify.py`) exactly one lock for the competition drew, and (`--online`) every lock is in this repo, numbered with no gaps.

## Timing evidence

- **RFC 3161 timestamps (from 31 Dec 2026).** Straight after each lock, two certificate authorities, DigiCert and Sectigo, sign its SHA-256 with their own clock. The receipt is checked from its own bytes: the hash it covers, the signature, and the certificate chain to the authority's root, pinned by the SHA-256 of its public key (DigiCert Trusted Root G4 `59df317b…729c`, Sectigo Public Time Stamping Root R46 `a4db8668…4795`; the full values are in `verify.py`). No network is needed. With OpenSSL: `openssl ts -verify -data lock-<n>.json -in lock-<n>.json.digicert.tsr -CAfile <DigiCert Trusted Root G4 .pem>`.
- **OpenTimestamps calendars.** Each calendar the lock was sent to writes its own clock into the stamp, seconds after the lock was made. The verifiers read that time and ask the calendar to confirm the stamp is real; a stamp typed by hand, or made later, fails.
- **GitHub's push log** (this repo's *Activity* tab) records when each lock was pushed, on GitHub's own clock. Commit dates can be set by whoever makes the commit, so rely on the push log, not the commit date.
- **OpenTimestamps in Bitcoin.** Drop `lock-<n>.json` and its `.ots` on [opentimestamps.org](https://opentimestamps.org), or run `ots verify`. This proves the lock existed, unchanged, by a given Bitcoin block, so it was never rewritten afterwards.

## Files

- `verify.py` — the Python verifier (standard library only). `test_verify.py` tampers with a real bundle fourteen ways and checks each one fails.
- `verify.mjs` — the Node verifier.
- `index.html` — the browser verifier.
