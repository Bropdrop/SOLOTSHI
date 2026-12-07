import hashlib
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import acquire_sources as acq


class ArchiveTests(unittest.TestCase):
    def make_archive(self, path, name, data=b"source fixture"):
        with tarfile.open(path, "w") as archive:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))

    def test_path_escape_and_executables(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example"
            self.make_archive(path, "../escape.c")
            with self.assertRaises(ValueError):
                list(acq.members(path, "tar"))
            self.make_archive(path, "run.exe")
            self.assertEqual(list(acq.members(path, "tar")), [])
            self.make_archive(path, "directory/file.c")
            self.assertEqual(list(acq.members(path, "tar")), [("directory/file.c", b"source fixture")])

    def test_cache_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            (cache / "artifacts").mkdir()
            (cache / "artifacts/test").write_bytes(b"modified")
            meta = {"id": "test", "sha256": hashlib.sha256(b"original").hexdigest()}
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                acq.acquire(meta, cache, offline=True)
