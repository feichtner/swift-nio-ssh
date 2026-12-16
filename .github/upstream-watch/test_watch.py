import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "upstream_watch", Path(__file__).with_name("watch.py")
)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


class SourceChangesTests(unittest.TestCase):
    def collect(self, files):
        base = {"main": "reviewed", "release": "v1", "advisories": {}, "pulls": {}}
        prefix = f"repos/{watch.UPSTREAM}"
        responses = {
            f"{prefix}/commits/main": {"sha": base["main"]},
            f"{prefix}/releases?per_page=100": [{"tag_name": base["release"]}],
            f"{prefix}/security-advisories?per_page=100": [],
            f"{prefix}/pulls?state=open&per_page=100": [
                {
                    "number": 123,
                    "title": "Move key parser",
                    "head": {"sha": "candidate"},
                }
            ],
            f"{prefix}/pulls/123/files?per_page=100": files,
        }
        with patch.object(watch, "gh", side_effect=responses.__getitem__):
            now = watch.current()
        return now, watch.diff(base, now)

    def assert_detected(self, files):
        now, lines = self.collect(files)
        self.assertEqual(
            now["pulls"],
            {"123": {"head": "candidate", "title": "Move key parser"}},
        )
        self.assertEqual(len(lines), 1)
        self.assertIn("new source PR", lines[0])

    def test_move_from_sources_to_tests_is_still_a_source_change(self):
        self.assert_detected(
            [
                {
                    "status": "renamed",
                    "filename": "Tests/KeyParser.swift",
                    "previous_filename": "Sources/NIOSSH/KeyParser.swift",
                }
            ]
        )

    def test_ordinary_source_change_is_detected(self):
        self.assert_detected(
            [{"status": "modified", "filename": "Sources/NIOSSH/KeyParser.swift"}]
        )

    def test_rename_within_sources_is_detected(self):
        self.assert_detected(
            [
                {
                    "status": "renamed",
                    "filename": "Sources/NIOSSH/NewParser.swift",
                    "previous_filename": "Sources/NIOSSH/KeyParser.swift",
                }
            ]
        )

    def test_tests_only_move_is_ignored(self):
        now, lines = self.collect(
            [
                {
                    "status": "renamed",
                    "filename": "Tests/NewParser.swift",
                    "previous_filename": "Tests/KeyParser.swift",
                }
            ]
        )
        self.assertEqual(now["pulls"], {})
        self.assertEqual(lines, [])


if __name__ == "__main__":
    unittest.main()
