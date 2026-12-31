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

import { createHash, createHmac } from 'node:crypto';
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

    // 5b. The proof: an independent calendar had this exact lock file before the round.
    const otsSrc = a.ots ?? `${a.lock}.ots`;
    try {
      const { digestMatches, stamps } = otsCalendarStamps(await loadBytes(otsSrc), lockHash);
      check('Timestamp receipt (.ots) is for this lock file', digestMatches);
      const confirmed = [];
      for (const s of stamps) {
        const h = await calendarHolds(s);
        const label = `Calendar ${s.calendar.replace(/^https?:\/\//, '')} holds the stamp${s.time ? ` (its clock: ${iso(s.time)})` : ''}`;
        if (h.ok === null) console.log(`SKIP  ${label}: ${h.why}`);
        else check(label, h.ok && s.time !== null, h.why);
        if (h.ok && s.time !== null) confirmed.push(s.time);
      }
      const earliest = confirmed.length ? Math.min(...confirmed) : null;
      check('Lock was timestamped by an independent calendar before its round was published',
        earliest !== null && earliest < roundAt,
        earliest === null ? 'no calendar confirmed a stamp' : `calendar ${iso(earliest)}, round ${iso(roundAt)}`);
    } catch (e) {
      check('Lock was timestamped by an independent calendar before its round was published', false, `${otsSrc}: ${e.message}`);
    }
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
