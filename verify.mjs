#!/usr/bin/env node
// KillerComps draw verifier — independent, zero dependencies, Node 18+.
//
//   node verify.mjs https://killercomps.com/verify/draw/<competition>
//   node verify.mjs --lock lock.json --entries entries.json --result result.json
//
// Every check is done HERE, from the raw files, with Node's own crypto and the
// public drand network. Nothing is taken on trust from KillerComps except the
// files themselves — and their hashes are checked against each other.
//
// Paths and URLs can be mixed: take lock.json and result.json from the public
// GitHub repo, and the entry list (which has names, so it is not on GitHub)
// from the site.

import { createHash, createHmac, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const RELAYS = ['https://api.drand.sh', 'https://drand.cloudflare.com'];

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

// The algorithm this file runs (step 6). A lock naming anything else is not
// one this verifier can vouch for.
const ALGORITHM = 'final_hmac = HMAC-SHA256(key = server_seed, message = drand_randomness); '
  + 'winner_index = int(first 15 hex of final_hmac, 16) mod entry_count; '
  + 'winner = entries[winner_index] (0-based, entries in the locked order)';

async function load(src) {
  if (/^https?:\/\//.test(src)) {
    const r = await fetch(src);
    if (!r.ok) throw new Error(`${src} -> HTTP ${r.status}`);
    return await r.text();
  }
  return await readFile(src, 'utf8');
}

async function loadBytes(src) {
  if (/^https?:\/\//.test(src)) {
    const r = await fetch(src);
    if (!r.ok) throw new Error(`${src} -> HTTP ${r.status}`);
    return Buffer.from(await r.arrayBuffer());
  }
  return await readFile(src);
}

// ---- OpenTimestamps: WHEN the lock existed, from someone other than us ----
//
// The lock's own `locked_at` is our note, inside the file being tested, so it
// cannot prove the lock came before its drand round. The .ots receipt can: each
// public calendar the lock was sent to prepends ITS OWN clock (4-byte unix
// seconds) and a random nonce before its pending attestation. Walking the
// receipt from the lock file's digest gives that time and the commitment the
// calendar computed. The receipt is our file too, so a time read from it is
// still only a claim, until the calendar itself is asked for that commitment:
// it answers only for commitments it really made, at the time it really made
// them. Only well-known public calendars are asked.
const OTS_MAGIC = Buffer.from('004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294', 'hex');
const OTS_PENDING = '83dfe30d2ef90c8e';
const OTS_CALENDARS = ['alice.btc.calendar.opentimestamps.org', 'bob.btc.calendar.opentimestamps.org',
  'finney.calendar.eternitywall.com', 'btc.calendar.catallaxy.com'];
const OTS_HASH = { 0x08: 'sha256', 0x02: 'sha1', 0x03: 'ripemd160' };

function otsCalendarStamps(bytes, fileDigestHex) {
  let i = 0;
  const need = (n) => { if (i + n > bytes.length) throw new Error('truncated .ots'); };
  const varuint = () => { let v = 0, s = 0, c; do { need(1); c = bytes[i++]; v += (c & 0x7f) * 2 ** s; s += 7; } while (c & 0x80); return v; };
  const varbytes = () => { const n = varuint(); need(n); const o = bytes.subarray(i, i + n); i += n; return o; };
  need(OTS_MAGIC.length);
  if (!bytes.subarray(0, OTS_MAGIC.length).equals(OTS_MAGIC)) throw new Error('not an OpenTimestamps file');
  i = OTS_MAGIC.length;
  if (varuint() !== 1) throw new Error('unknown .ots version');
  need(33);
  if (bytes[i++] !== 0x08) throw new Error('.ots is not over a sha256 digest');
  const digest = bytes.subarray(i, i + 32).toString('hex'); i += 32;
  if (digest !== fileDigestHex) return { digestMatches: false, stamps: [] };
  const stamps = [];
  const walk = (msg, time) => {
    for (;;) {
      need(1);
      const tag = bytes[i++];
      if (tag === 0xff) { walk(msg, time); continue; }
      if (tag === 0x00) {
        need(8);
        const kind = bytes.subarray(i, i + 8).toString('hex'); i += 8;
        const payload = varbytes();
        if (kind === OTS_PENDING) {
          let j = 0, n = 0, s = 0, c; do { c = payload[j++]; n += (c & 0x7f) * 2 ** s; s += 7; } while (c & 0x80);
          stamps.push({ calendar: payload.subarray(j, j + n).toString('utf8'), time, commitment: msg.toString('hex') });
        }
        return;
      }
      if (tag === 0xf0 || tag === 0xf1) {
        const arg = varbytes();
        if (tag === 0xf1 && arg.length === 4) time = arg.readUInt32BE(0) * 1000;
        msg = tag === 0xf0 ? Buffer.concat([msg, arg]) : Buffer.concat([arg, msg]);
        continue;
      }
      if (OTS_HASH[tag]) { msg = createHash(OTS_HASH[tag]).update(msg).digest(); continue; }
      if (tag === 0xf2) { msg = Buffer.from(msg).reverse(); continue; }
      if (tag === 0xf3) { msg = Buffer.from(msg.toString('hex'), 'utf8'); continue; }
      throw new Error(`unsupported .ots op 0x${tag.toString(16)}`);
    }
  };
  walk(Buffer.from(digest, 'hex'), null);
  return { digestMatches: true, stamps };
}

// true = the calendar holds it (200: in Bitcoin; 404 "Pending": awaiting Bitcoin),
// false = the calendar never made this commitment, null = could not ask.
async function calendarHolds(stamp) {
  let host;
  try { host = new URL(stamp.calendar).host; } catch { return { ok: false, why: 'bad calendar address' }; }
  if (!OTS_CALENDARS.includes(host)) return { ok: false, why: `${host} is not a known public calendar` };
  let r;
  try {
    r = await fetch(`https://${host}/timestamp/${stamp.commitment}`, {
      headers: { Accept: 'application/vnd.opentimestamps.v1' }, signal: AbortSignal.timeout(15000),
    });
  } catch {
    return { ok: null, why: `${host} unreachable` };
  }
  const body = r.ok ? '' : await r.text();
  return { ok: r.ok || (r.status === 404 && /pending/i.test(body)), why: r.ok ? 'in Bitcoin' : `HTTP ${r.status} ${body.trim().slice(0, 60)}` };
}

// ---- RFC 3161: a certificate authority's signed "this existed at" --------
//
// From 31 Dec 2026 each lock also carries receipts from DigiCert and Sectigo
// (lock-<n>.json.<provider>.tsr). Unlike a calendar stamp, a receipt needs no
// one to be asked: it is checked here from its own bytes — the hash it covers,
// the authority's signature, and its certificate chain up to a pinned root key
// (SHA-256 of the root's SubjectPublicKeyInfo; compare with the CA's own root).
const TSA_ROOTS = {
  '59df317bfa9f4f0ab7ca514d7772296aa2c765b87664d08b96e57399e364729c': 'DigiCert Trusted Root G4',
  'a4db8668c6796ebf476ddc5ace453a9260dbd4dbb09f51ecec9a839003824795': 'Sectigo Public Time Stamping Root R46',
};
const TSA_PROVIDERS = ['digicert', 'sectigo'];
const DER_HASH = { '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512' };
const RSA_SIG = { '1.2.840.113549.1.1.11': 'sha256', '1.2.840.113549.1.1.12': 'sha384', '1.2.840.113549.1.1.13': 'sha512' };
const OID_RSA = '1.2.840.113549.1.1.1';
const EKU_TIMESTAMPING = Buffer.from('06082b06010505070308', 'hex');

function derNode(b, at = 0, limit = b.length) {
  if (at + 2 > limit) throw new Error('DER: truncated');
  const tag = b[at];
  let len = b[at + 1];
  let cs = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || cs + n > limit) throw new Error('DER: bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[cs + i];
    cs += n;
  }
  if (cs + len > limit) throw new Error('DER: content runs past its parent');
  return { tag, hs: at, cs, end: cs + len };
}
function derKids(b, n) {
  const out = [];
  for (let at = n.cs; at < n.end;) { const c = derNode(b, at, n.end); out.push(c); at = c.end; }
  return out;
}
function derExpect(b, n, tag) {
  if (n.tag !== tag) throw new Error(`DER: expected tag 0x${tag.toString(16)}, found 0x${n.tag.toString(16)}`);
  return derKids(b, n);
}
const derRaw = (b, n) => b.subarray(n.hs, n.end);
const derContent = (b, n) => b.subarray(n.cs, n.end);
function derOid(b, n) {
  if (n.tag !== 0x06) throw new Error('DER: expected an OID');
  const c = derContent(b, n);
  const parts = [Math.min(Math.floor(c[0] / 40), 2), c[0] >= 80 ? c[0] - 80 : c[0] % 40];
  let v = 0;
  for (const ch of c.subarray(1)) { v = v * 128 + (ch & 0x7f); if (!(ch & 0x80)) { parts.push(v); v = 0; } }
  return parts.join('.');
}
function derTime(b, n) {
  const s = derContent(b, n).toString('ascii');
  let m;
  if (n.tag === 0x17 && (m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/))) {
    const y = Number(m[1]);
    return Date.UTC(y < 50 ? 2000 + y : 1900 + y, m[2] - 1, m[3], m[4], m[5], m[6]);
  }
  if (n.tag === 0x18 && (m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/))) {
    return Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6]) + (m[7] ? Number(`0${m[7]}`) * 1000 : 0);
  }
  throw new Error('DER: unreadable time');
}
function rsaVerify(data, sig, spki, hash) {
  if (!hash || hash === 'unsupported') return false;
  try {
    return cryptoVerify(hash, data, createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' }), sig);
  } catch { return false; }
}
function readCert(c) {
  const cert = derExpect(c, derNode(c), 0x30);
  const tbs = derExpect(c, cert[0], 0x30);
  const i = tbs[0].tag === 0xa0 ? 1 : 0;
  const validity = derKids(c, tbs[i + 3]);
  const out = {
    raw: c, tbs: derRaw(c, cert[0]), serial: Buffer.from(derContent(c, tbs[i])).toString('hex').replace(/^(00)+/, ''),
    issuer: derRaw(c, tbs[i + 2]), subject: derRaw(c, tbs[i + 4]), spki: derRaw(c, tbs[i + 5]),
    notBefore: derTime(c, validity[0]), notAfter: derTime(c, validity[1]),
    sigHash: RSA_SIG[derOid(c, derKids(c, cert[1])[0])] ?? 'unsupported',
    sig: derContent(c, cert[2]).subarray(1), timestamping: false, ski: null, cn: '?',
  };
  for (const rdn of derKids(c, tbs[i + 4])) for (const atv of derKids(c, rdn)) {
    const p = derKids(c, atv);
    if (derOid(c, p[0]) === '2.5.4.3') out.cn = derContent(c, p[1]).toString('utf8');
  }
  for (const n of tbs.slice(i + 6)) {
    if (n.tag !== 0xa3) continue;
    for (const ext of derKids(c, derKids(c, n)[0])) {
      const p = derKids(c, ext);
      const value = derContent(c, p[p.length - 1]);
      const o = derOid(c, p[0]);
      if (o === '2.5.29.37') out.timestamping = value.includes(EKU_TIMESTAMPING);
      else if (o === '2.5.29.14') out.ski = Buffer.from(derContent(value, derNode(value))).toString('hex');
    }
  }
  return out;
}
// Throws on anything that does not check out; returns { time (ms), accuracy (ms), signer, root }.
function verifyTsr(b, digestHex) {
  const resp = derExpect(b, derNode(b), 0x30);
  const status = derExpect(b, resp[0], 0x30);
  if (![0, 1].includes(derContent(b, status[0]).readUIntBE(0, derContent(b, status[0]).length))) throw new Error('the authority did not grant the timestamp');
  const ci = derExpect(b, resp[1], 0x30);
  if (derOid(b, ci[0]) !== '1.2.840.113549.1.7.2') throw new Error('token is not SignedData');
  const sd = derExpect(b, derKids(b, ci[1])[0], 0x30);
  const encap = derExpect(b, sd[2], 0x30);
  if (derOid(b, encap[0]) !== '1.2.840.113549.1.9.16.1.4') throw new Error('token does not carry a TSTInfo');
  const tstBytes = derContent(b, derKids(b, encap[1])[0]);
  let certs = [];
  let signerInfos = null;
  for (const n of sd.slice(3)) {
    if (n.tag === 0xa0) certs = derKids(b, n).filter((c) => c.tag === 0x30).map((c) => readCert(derRaw(b, c)));
    else if (n.tag === 0x31) signerInfos = derKids(b, n);
  }
  if (!signerInfos?.length) throw new Error('token has no signer');

  const t = tstBytes;
  const tst = derExpect(t, derNode(t), 0x30);
  const imprint = derExpect(t, tst[2], 0x30);
  if (derOid(t, derKids(t, imprint[0])[0]) !== '2.16.840.1.101.3.4.2.1') throw new Error('the receipt does not use SHA-256');
  if (Buffer.from(derContent(t, imprint[1])).toString('hex') !== digestHex) throw new Error('the receipt is for a different file');
  const time = derTime(t, tst[4]);
  let accuracy = 1000;
  for (const n of tst.slice(5)) {
    if (n.tag !== 0x30) continue;
    let acc = 0;
    for (const x of derKids(t, n)) {
      const c = derContent(t, x);
      const v = c.length ? c.readUIntBE(0, c.length) : 0;
      acc += x.tag === 0x02 ? v * 1000 : x.tag === 0x80 ? v : x.tag === 0x81 ? v / 1000 : 0;
    }
    if (acc > 0) accuracy = acc;
  }

  const si = derExpect(b, signerInfos[0], 0x30);
  const digestAlg = DER_HASH[derOid(b, derKids(b, si[2])[0])];
  if (si[3].tag !== 0xa0) throw new Error('signer has no signed attributes');
  const signedAttrs = Buffer.concat([Buffer.from([0x31]), derRaw(b, si[3]).subarray(1)]);
  const sigAlg = derOid(b, derKids(b, si[4])[0]);
  const hashFn = sigAlg === OID_RSA ? digestAlg : RSA_SIG[sigAlg];
  if (!digestAlg || !hashFn) throw new Error(`unsupported signature algorithm ${sigAlg}`);
  let md = null;
  let ct = null;
  for (const attr of derKids(b, si[3])) {
    const p = derKids(b, attr);
    const val = derKids(b, p[1])[0];
    const o = derOid(b, p[0]);
    if (o === '1.2.840.113549.1.9.4') md = Buffer.from(derContent(b, val)).toString('hex');
    else if (o === '1.2.840.113549.1.9.3') ct = derOid(b, val);
  }
  if (ct !== '1.2.840.113549.1.9.16.1.4' || md !== createHash(digestAlg).update(tstBytes).digest('hex')) {
    throw new Error('the signed attributes do not match the timestamp');
  }

  let signer = null;
  const sid = si[1];
  if (sid.tag === 0x30) {
    const p = derKids(b, sid);
    const issuer = derRaw(b, p[0]);
    const serial = Buffer.from(derContent(b, p[1])).toString('hex').replace(/^(00)+/, '');
    signer = certs.find((c) => c.issuer.equals(issuer) && c.serial === serial) ?? null;
  } else if (sid.tag === 0x80) {
    const ski = Buffer.from(derContent(b, sid)).toString('hex');
    signer = certs.find((c) => c.ski === ski) ?? null;
  }
  if (!signer) throw new Error('the signing certificate is not in the receipt');
  if (!rsaVerify(signedAttrs, derContent(b, si[5]), signer.spki, hashFn)) throw new Error("the authority's signature does not match");
  if (!signer.timestamping) throw new Error('the signing certificate is not for timestamping');

  let cur = signer;
  for (let depth = 0; depth < 6; depth++) {
    if (time < cur.notBefore || time > cur.notAfter) throw new Error(`certificate '${cur.cn}' was not valid at the stamped time`);
    const root = TSA_ROOTS[createHash('sha256').update(cur.spki).digest('hex')];
    if (root) return { time, accuracy, signer: signer.cn, root };
    const next = certs.find((c) => c.subject.equals(cur.issuer) && !c.raw.equals(cur.raw) && rsaVerify(cur.tbs, cur.sig, c.spki, cur.sigHash));
    if (!next) break;
    cur = next;
  }
  throw new Error('the certificate chain does not reach a trusted root');
}

function args(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) out[argv[i].slice(2)] = argv[++i];
    else out.page = argv[i];
  }
  return out;
}

let failures = 0;
function check(label, ok, detail = '') {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`);
  if (!ok) failures++;
}

async function main() {
  const a = args(process.argv.slice(2));

  // From a proof page: its report.json names the lock, entry list and result.
  let report = null;
  if (a.page) {
    const page = a.page.replace(/\/+$/, '').replace(/\/report\.json$/, '');
    report = JSON.parse(await load(page + '/report.json'));
    if (!report.lock) throw new Error('This draw did not go through a lock (drawn before locks existed), so there is no lock to verify.');
    a.lock ??= report.lock.lock_url;
    a.entries ??= report.lock.entries_url;
    a.result ??= report.lock.result_url;
  }
  if (!a.lock || !a.entries || !a.result) {
    console.error('Usage: node verify.mjs <proof page URL>\n   or: node verify.mjs --lock <file|url> --entries <file|url> --result <file|url>');
    process.exit(2);
  }

  const lockText = await load(a.lock);
  const entriesText = await load(a.entries);
  const result = JSON.parse(await load(a.result));
  const lock = JSON.parse(lockText);

  console.log(`\n${lock.title}  (competition ${lock.competition_id})`);
  console.log(`locked ${lock.locked_at}, ${lock.entry_count} entries, drand round ${lock.drand_round}\n`);

  // 1. The lock file is the one the result was drawn from.
  const lockHash = sha256(lockText);
  check('Lock file hash matches the result', lockHash === result.commitment_hash, lockHash);
  const urlHash = (String(a.lock).match(/[0-9a-f]{64}/) || [])[0];
  if (urlHash) check('Lock file hash matches its URL', lockHash === urlHash);

  // 2. The entry list is the one locked.
  const entriesHash = sha256(entriesText);
  const entries = JSON.parse(entriesText);
  check('Entry list hash matches the lock', entriesHash === lock.entries_hash, entriesHash);
  check('Entry count matches the lock', entries.length === lock.entry_count, `${entries.length}`);

  // 3. The seed revealed after the draw is the one committed before it.
  check('Server seed matches the hash committed before the draw', sha256(result.server_seed) === lock.server_seed_hash);

  check('Lock names the algorithm this verifier runs', lock.algorithm === ALGORITHM, lock.algorithm ? '' : 'missing');

  // 4. The randomness is drand's, for the round named in the lock — asked of two relays.
  const chain = lock.drand_chain_hash;
  let randomness = null;
  for (const relay of RELAYS) {
    try {
      const b = await (await fetch(`${relay}/${chain}/public/${lock.drand_round}`)).json();
      check(`drand round ${lock.drand_round} from ${new URL(relay).host}`, b.randomness === result.drand_randomness);
      if (report?.drand) {
        check(`Report's drand round, randomness and signature match ${new URL(relay).host}`,
          Number(report.drand.round) === Number(lock.drand_round)
            && report.drand.randomness === b.randomness && report.drand.signature === b.signature);
      }
      randomness ??= b.randomness;
    } catch (e) {
      console.log(`SKIP  ${relay} unreachable (${e.message})`);
    }
  }
  if (!randomness) check('drand reachable', false, 'no relay answered');

  // 5. The lock came before the round existed.
  let roundAt = null;
  try {
    const info = await (await fetch(`${RELAYS[0]}/${chain}/info`)).json();
    roundAt = (info.genesis_time + (lock.drand_round - 1) * info.period) * 1000;
  } catch (e) {
    check('drand round time', false, e.message);
  }
  if (roundAt !== null) {
    const iso = (ms) => new Date(ms).toISOString();
    if (lock.drand_round_expected_at !== undefined) {
      check('Lock states the true time of its round', Date.parse(lock.drand_round_expected_at) === roundAt,
        `lock says ${lock.drand_round_expected_at}, drand says ${iso(roundAt)}`);
    }
    // Our own note. Consistent or not, it proves nothing by itself: see 5b.
    const lockedAt = Date.parse(lock.locked_at);
    check("Lock's own locked_at is before its round (our note, not the proof)", lockedAt < roundAt,
      `locked ${iso(lockedAt)}, round ${iso(roundAt)}`);

    // 5b. The proof: an independent authority had this exact lock file before the round.
    const confirmed = [];
    for (const provider of TSA_PROVIDERS) {
      let bytes = null;
      try {
        bytes = await loadBytes(a[provider] ?? `${a.lock}.${provider}.tsr`);
      } catch {
        console.log(`SKIP  No ${provider} timestamp receipt (locks before 31 Dec 2026 have none)`);
        continue;
      }
      try {
        const v = verifyTsr(bytes, lockHash);
        check(`${provider} receipt is valid: signed by ${v.signer}, chains to ${v.root}`, true, `stamped ${iso(v.time)}`);
        const before = v.time + v.accuracy < roundAt;
        check(`${provider} stamped the lock before its round was published`, before,
          `${((roundAt - v.time) / 1000).toFixed(0)}s before`);
        if (before) confirmed.push(v.time);
      } catch (e) {
        check(`${provider} receipt is valid`, false, e.message);
      }
    }

    const otsSrc = a.ots ?? `${a.lock}.ots`;
    try {
      const { digestMatches, stamps } = otsCalendarStamps(await loadBytes(otsSrc), lockHash);
      check('Timestamp receipt (.ots) is for this lock file', digestMatches);
      for (const s of stamps) {
        const h = await calendarHolds(s);
        const label = `Calendar ${s.calendar.replace(/^https?:\/\//, '')} holds the stamp${s.time ? ` (its clock: ${iso(s.time)})` : ''}`;
        if (h.ok === null) console.log(`SKIP  ${label}: ${h.why}`);
        else check(label, h.ok && s.time !== null, h.why);
        if (h.ok && s.time !== null) confirmed.push(s.time);
      }
    } catch (e) {
      if (confirmed.length) console.log(`SKIP  OpenTimestamps receipt: ${e.message}`);
      else check('Timestamp receipt (.ots) can be read', false, `${otsSrc}: ${e.message}`);
    }
    const earliest = confirmed.length ? Math.min(...confirmed) : null;
    check('Lock was timestamped by an independent authority before its round was published',
      earliest !== null && earliest < roundAt,
      earliest === null ? 'no authority or calendar confirmed a stamp' : `earliest ${iso(earliest)}, round ${iso(roundAt)}`);
  }

  // 6. Reproduce the winner from nothing but the above.
  const hmac = createHmac('sha256', result.server_seed).update(randomness ?? result.drand_randomness, 'utf8').digest('hex');
  check('HMAC-SHA256(seed, randomness) matches', hmac === result.final_hmac);
  const index = Number(BigInt('0x' + hmac.slice(0, 15)) % BigInt(entries.length));
  check('Winning index reproduced', index === result.winner_index, `${index}`);
  check('Winning ticket is that entry on the locked list', entries[index]?.[0] === result.winning_ticket,
    `#${entries[index]?.[0]} ${entries[index]?.[1] ?? ''}`);

  console.log(failures ? `\n${failures} check(s) FAILED.` : '\nAll checks passed. The winner is reproduced from the lock and public randomness.');
  if (String(a.lock).startsWith('http')) {
    console.log(`\nBitcoin timestamp of the lock: download ${a.lock}.ots and drop it, with the lock file, on https://opentimestamps.org`);
  }
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error('ERROR ' + e.message); process.exit(2); });
