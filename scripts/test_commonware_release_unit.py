"""Check the release layout locally, without tagging, publishing or executing a download."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).resolve().with_name("package_release.sh")
BINARIES = ("stateset-sequencer", "ves-validator")


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.dist = self.root / "dist"
        self.inputs = {}
        for name in BINARIES:
            path = self.root / f"release-{name}" / name
            path.parent.mkdir()
            path.write_bytes(name.encode())
            self.inputs[name] = path

    def package(self):
        return subprocess.run(["bash", SCRIPT], cwd=self.root, capture_output=True,
                              env=dict(os.environ, RUNNER_TEMP=str(self.root), VERSION="1.2.3"))

    def test_only_the_tested_bytes_and_executable_are_in_each_archive(self):
        result = self.package()
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = []
        for name in BINARIES:
            archive = self.dist / f"{name}-1.2.3-x86_64-unknown-linux-gnu.tar.gz"
            expected.append(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}")
            with tarfile.open(archive, "r:gz") as bundle:
                self.assertEqual(bundle.getnames(), [name])
                self.assertEqual(bundle.getmember(name).mode, 0o755)
                self.assertEqual(bundle.extractfile(name).read(), name.encode())
        self.assertEqual((self.dist / "SHA256SUMS").read_text().splitlines(), expected)
        self.assertNotEqual(self.package().returncode, 0, "must not reuse a previous output directory")

    def test_missing_empty_or_linked_download_stops_both_packages(self):
        for name, path in self.inputs.items():
            for case in ("missing", "empty", "link"):
                with self.subTest(binary=name, case=case):
                    path.unlink()
                    if case == "empty":
                        path.touch()
                    if case == "link":
                        path.symlink_to(SCRIPT)
                    self.assertNotEqual(self.package().returncode, 0)
                    self.assertFalse(self.dist.exists())
                    path.unlink(missing_ok=True)
                    path.write_bytes(name.encode())


if __name__ == "__main__":
    unittest.main()
