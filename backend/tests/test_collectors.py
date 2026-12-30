import json
import tempfile
import unittest
from pathlib import Path

from app.collectors import _read_batch


class SuricataCollectorTests(unittest.TestCase):
    def test_reads_only_complete_records_and_resumes_at_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            path.write_text('{"event_type":"alert"}\n{"event_type":"flow"}', encoding="utf-8")

            first_batch, position, identity = _read_batch(path, 0, None)
            self.assertEqual(first_batch, [{"event_type": "alert"}])
            self.assertEqual(json.loads(path.read_text(encoding="utf-8").splitlines()[0]), first_batch[0])

            with path.open("a", encoding="utf-8") as stream:
                stream.write("\n")
            second_batch, _, _ = _read_batch(path, position, identity)
            self.assertEqual(second_batch, [{"event_type": "flow"}])

    def test_file_replacement_resets_the_read_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            path.write_text('{"event_type":"old"}\n', encoding="utf-8")
            _, position, identity = _read_batch(path, 0, None)
            replacement = Path(directory) / "replacement.json"
            replacement.write_text('{"event_type":"new"}\n', encoding="utf-8")
            replacement.replace(path)
            records, _, _ = _read_batch(path, position, identity)
            self.assertEqual(records, [{"event_type": "new"}])


if __name__ == "__main__":
    unittest.main()
