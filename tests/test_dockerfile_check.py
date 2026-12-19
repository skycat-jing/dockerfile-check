import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dockerfile_check import lint, main

class DockerfileCheckTests(unittest.TestCase):
    def test_reports_untagged_latest_and_root_user(self):
        got = lint(["FROM python:latest\n", "CMD [\"python\", \"app.py\"]\n"])
        self.assertEqual(["pinned-base-image", "non-root-user"], [x.rule for x in got])

    def test_pinned_image_nonroot_and_scratch_are_clean(self):
        self.assertEqual([], lint(["FROM python:3.12-slim\n", "USER 10001\n", "CMD python app.py\n"]))
        self.assertEqual([], lint(["FROM scratch\n", "USER 10001\n"]))

    def test_flags_secret_arg_and_env_both_forms(self):
        got = lint(["FROM alpine:3.20\n", "ARG API_TOKEN=example\n", "ENV DB_PASSWORD example\n"])
        self.assertEqual(["secret-in-build-arg", "secret-in-build-arg", "non-root-user"], [x.rule for x in got])

    def test_flags_add_but_not_copy_or_url_add(self):
        got = lint(["FROM alpine:3\n", "ADD local.txt /app/\n", "ADD https://example.org/a /tmp/a\n", "COPY app /app\n", "USER app\n"])
        self.assertEqual(["prefer-copy"], [x.rule for x in got])
        self.assertEqual(2, got[0].line)

    def test_continuations_preserve_start_line(self):
        got = lint(["FROM alpine:3", "ARG " + chr(92), "  SERVICE_TOKEN=example"])
        self.assertEqual(2, got[0].line)
        self.assertEqual("secret-in-build-arg", got[0].rule)

    def test_comments_and_blank_lines_ignored(self):
        self.assertEqual([], lint(["# FROM alpine:latest\n", "\n", "FROM alpine:3\n", "USER app\n"]))

    def test_cli_returns_one_for_findings_zero_for_clean_two_for_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"Dockerfile"; p.write_text("FROM alpine:latest\n", encoding="utf-8")
            out=io.StringIO()
            with contextlib.redirect_stdout(out): code=main([str(p)])
            self.assertEqual(1, code)
            self.assertIn("pinned-base-image", out.getvalue())
            p.write_text("FROM alpine:3\nUSER app\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(0, main([str(p)]))
            self.assertEqual(2, main([str(Path(tmp)/"missing")]))

if __name__ == "__main__": unittest.main()
