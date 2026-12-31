#!/usr/bin/env python3
"""
Tamper tests for verify.py:  python3 test_verify.py

Each test takes the real fixture bundle in fixtures/test-lock (a test
lock with genuine DigiCert and Sectigo receipts, taken 151s before its drand
round, and that round's real beacon), changes one thing a cheat would change,
and asserts verify.py FAILS it. The untouched bundle must pass.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = next(p for p in (os.path.join(HERE, "fixtures", "test-lock"),
                          os.path.join(HERE, "..", "..", "tests", "Fixtures", "draw-proof")) if os.path.isdir(p))
sys.path.insert(0, HERE)
import verify  # noqa: E402


def run(folder, *extra):
    verify.results.clear()
    out = io.StringIO()
    old = sys.argv
    sys.argv = ["verify.py", folder, *extra]
    try:
        with contextlib.redirect_stdout(out):
            code = verify.main()
    finally:
        sys.argv = old
    failed = [n for s, n in verify.results if s == verify.FAILED]
    return code, failed, out.getvalue()


class Tamper(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for name in os.listdir(FIXTURE):
            shutil.copy(os.path.join(FIXTURE, name), self.dir)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def edit_json(self, name, fn):
        p = os.path.join(self.dir, name)
        with open(p, "rb") as f:
            data = json.loads(f.read())
        fn(data)
        with open(p, "wb") as f:
            f.write(json.dumps(data).encode())

    def edit_bytes(self, name, fn):
        p = os.path.join(self.dir, name)
        with open(p, "rb") as f:
            data = bytearray(f.read())
        data = fn(data)
        with open(p, "wb") as f:
            f.write(bytes(data))

    def assertFailsWith(self, phrase):
        code, failed, out = run(self.dir)
        self.assertEqual(code, 1, out)
        self.assertTrue(any(phrase in f for f in failed), f"expected a failure containing {phrase!r}, got {failed}")

    # ------------------------------------------------------------------

    def test_untouched_bundle_passes(self):
        code, failed, out = run(self.dir)
        self.assertEqual(code, 0, out)
        self.assertEqual(failed, [])
        self.assertIn("lock existed 151s before", out)

    def test_an_entry_swapped_after_the_lock(self):
        self.edit_json("entries.json", lambda e: e.__setitem__(3, [4, "Someone Else"]))
        self.assertFailsWith("entry list is exactly the one locked")

    def test_entries_reordered(self):
        self.edit_json("entries.json", lambda e: e.reverse())
        self.assertFailsWith("entry list is exactly the one locked")

    def test_a_different_seed(self):
        self.edit_json("result.json", lambda r: r.__setitem__("server_seed", "another-seed"))
        self.assertFailsWith("revealed seed is the one fixed")

    def test_a_different_round_in_the_lock(self):
        # Editing the lock changes its bytes: the receipts no longer cover it.
        self.edit_json("lock.json", lambda l: l.__setitem__("drand_round", l["drand_round"] + 1))
        self.assertFailsWith("timestamp receipt is valid")

    def test_randomness_not_drands(self):
        self.edit_json("result.json", lambda r: r.__setitem__("drand_randomness", "00" * 32))
        self.assertFailsWith("published beacon for that round")

    def test_a_forged_drand_signature(self):
        self.edit_json("drand-beacon.json", lambda b: b.__setitem__("signature", "ab" * 96))
        self.assertFailsWith("SHA-256 of drand's signature")

    def test_a_different_winning_ticket(self):
        self.edit_json("result.json", lambda r: r.__setitem__("winning_ticket", r["winning_ticket"] + 1))
        self.assertFailsWith("winning ticket is the entry")

    def test_a_different_winning_position(self):
        self.edit_json("result.json", lambda r: r.__setitem__("winner_index", r["winner_index"] + 1))
        self.assertFailsWith("winning position reproduces")

    def test_a_receipt_with_one_byte_changed(self):
        def flip(b):
            b[-40] ^= 1
            return b
        self.edit_bytes("lock.json.digicert.tsr", flip)
        self.assertFailsWith("digicert: timestamp receipt is valid")

    def test_a_receipt_for_another_file(self):
        shutil.copy(os.path.join(self.dir, "lock.json.digicert.tsr"), os.path.join(self.dir, "lock.json.forged.tsr"))
        # A receipt is only valid for the exact lock bytes: change one space in the lock.
        self.edit_bytes("lock.json", lambda b: b.replace(b'"v": 1', b'"v":  1'))
        self.assertFailsWith("timestamp receipt is valid")

    def test_a_receipt_stamped_after_the_round(self):
        # Move the round 10 minutes earlier than drand's real schedule: the genuine
        # receipts are then AFTER it, and must not count as "before".
        chain = verify.DRAND_CHAINS[next(iter(verify.DRAND_CHAINS))]
        saved = chain["genesis"]
        chain["genesis"] = saved - 600
        try:
            code, failed, out = run(self.dir)
        finally:
            chain["genesis"] = saved
        self.assertEqual(code, 1, out)
        self.assertTrue(any("stamped before the random number" in f for f in failed), failed)

    def test_a_second_drawn_lock_in_the_history(self):
        self.edit_json("history.json", lambda h: h.append({"id": 2, "status": "drawn", "commitment_hash": "00" * 32}))
        self.assertFailsWith("Exactly one lock drew")

    def test_a_different_formula(self):
        # The lock's own algorithm text cannot change without breaking the receipts,
        # but a bundle claiming another formula must not pass either.
        self.edit_bytes("lock.json", lambda b: b.replace(b"mod entry_count", b"mod 7"))
        self.assertFailsWith("winner formula")


if __name__ == "__main__":
    unittest.main(verbosity=2)
