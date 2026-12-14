"""Check archive cross-references separately from the validator's signature checks."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_commonware_replacement import archive_headers, check_replacement, match_header


class ReplacementEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_wrong_committee_stops_before_proof_verification(self):
        (self.root / "committee.json").write_text("{}")
        with patch("check_commonware_replacement.subprocess.run") as run:
            with self.assertRaisesRegex(AssertionError, "wrong bootstrap committee"):
                check_replacement(self.root, Path("validator"), "0" * 64, 0)
            run.assert_not_called()

    def test_archive_height_and_all_header_fields_are_bound(self):
        def frame(payload):
            return len(payload).to_bytes(4, "big") + payload

        def block(height):
            return frame(bytes([1])*32 + height.to_bytes(8, "big") + bytes([2])*32
                         + (-2).to_bytes(8, "big", signed=True) + bytes([3])*32
                         + (1).to_bytes(4, "big") + bytes([4])*32 + bytes([5])*32 + b"body")

        tip = dict(network=[1]*32, height=2, parent=[2]*32, time_ms=-2, body_hash=[3]*32, count=1,
                   receipts_root=[4]*32, state_root=[5]*32)
        prefix = b"VESARCH1" + frame(json.dumps({"header": tip}).encode())
        wire = prefix + block(1) + block(2)
        archive = self.root / "history.ves"
        archive.write_bytes(wire)
        headers = archive_headers(archive, tip)
        match_header(headers, dict(tip, height=1))
        for key, value in tip.items():
            changed = tip.copy()
            changed[key] = [0]*32 if isinstance(value, list) else value + 1
            with self.subTest(key=key), self.assertRaisesRegex(AssertionError, "different history"):
                match_header(headers, changed)
        for data in [wire[:-1], wire + b"x", prefix + block(2) + block(1), prefix + block(1), b"BAD"]:
            archive.write_bytes(data)
            with self.assertRaises(AssertionError):
                archive_headers(archive, tip)


if __name__ == "__main__":
    unittest.main()
