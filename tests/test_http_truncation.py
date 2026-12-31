"""Synthetic HTTP framing regression tests; no DNS, TLS or network I/O."""
import http.client
import io
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import MagicMock, patch

from gravityguard.build_candidate import build
from gravityguard.core import AuditError
from tests.fixtures import CandidateFixture


class _ResponseSocket:
    def __init__(self, wire):
        self.wire = wire

    def makefile(self, *args, **kwargs):
        return io.BytesIO(self.wire)


def _response(headers, body):
    wire = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Connection: close\r\n" + headers + b"\r\n" + body)
    response = http.client.HTTPResponse(_ResponseSocket(wire))
    response.begin()
    return response


def _fixed(body, declared=None):
    length = len(body) if declared is None else declared
    return _response(b"Content-Length: %d\r\n" % length, body)


def _chunked(body, *, declared=None, terminate=True):
    length = len(body) if declared is None else declared
    wire = b"%x\r\n" % length + body
    if declared is None:
        wire += b"\r\n"
    if terminate:
        wire += b"0\r\n\r\n"
    return _response(b"Transfer-Encoding: chunked\r\n", wire)


class HTTPTruncationTests(CandidateFixture, unittest.TestCase):
    def test_remote_build_with_real_http_reader(self):
        prefix = b"alpha.test\nbravo.test\ncharlie.test\n"
        full = prefix + b"delta.test\n"
        hosts = ("a.example.test", "b.example.test", "allowed.example.test")
        cases = (
            ("fixed_complete", lambda: _fixed(full), None),
            ("fixed_short", lambda: _fixed(prefix, len(full)),
             "Source length did not reconcile"),
            ("chunked_complete", lambda: _chunked(full), None),
            ("chunked_missing_terminator", lambda: _chunked(prefix, terminate=False),
             "IncompleteRead"),
            ("chunked_short", lambda: _chunked(prefix, declared=len(full), terminate=False),
             "IncompleteRead"),
            ("close_delimited_complete", lambda: _response(b"", full),
             "Source lacks verifiable HTTP body framing"),
            ("close_delimited_prefix", lambda: _response(b"", prefix),
             "Source lacks verifiable HTTP body framing"),
            ("ambiguous_framing", lambda: _response(
                b"Transfer-Encoding: chunked\r\nContent-Length: 1\r\n", b"0\r\n\r\n"),
             "Unsupported or ambiguous source transfer framing"),
            ("unsupported_transfer", lambda: _response(
                b"Transfer-Encoding: gzip\r\n", prefix),
             "Unsupported or ambiguous source transfer framing"),
            ("duplicate_length", lambda: _response(
                b"Content-Length: 1\r\nContent-Length: 2\r\n", prefix),
             "Source content length invalid or too large"),
        )
        for name, second, error in cases:
            with self.subTest(case=name):
                original = self.base.read_bytes()
                before = set(self.root.rglob("*"))
                requests = []
                responses = {
                    hosts[0]: lambda: _fixed(b"shared.test\nnew.test\n"),
                    hosts[1]: second,
                    hosts[2]: lambda: _fixed(b"new-allow.test\n"),
                }

                def connect(host, *args, **kwargs):
                    connection = MagicMock()

                    def getresponse():
                        requests.append(host)
                        return responses[host]()

                    connection.getresponse.side_effect = getresponse
                    return connection

                try:
                    with patch("gravityguard.build_candidate.socket.getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), \
                         patch("gravityguard.build_candidate.http.client.HTTPSConnection",
                               side_effect=connect):
                        if error:
                            with self.assertRaisesRegex(AuditError, r"Source 2 .*failed: " + error):
                                build(self.base, self.result, allowed_hosts=hosts)
                        else:
                            report = build(self.base, self.result, allowed_hosts=hosts)
                            self.assertEqual(report["state"], "STAGED_FOR_MANUAL_REVIEW")
                            self.assertFalse(report["live_activation"])
                            self.assertTrue(self.result.is_file())
                            with closing(sqlite3.connect(self.result)) as db:
                                self.assertEqual(db.execute(
                                    "SELECT domain,adlist_id FROM gravity ORDER BY adlist_id,domain"
                                ).fetchall(), [("new.test", 1), ("shared.test", 1)] + [
                                    (domain, 2) for domain in sorted(full.decode().splitlines())
                                ])
                                self.assertEqual(db.execute("SELECT * FROM antigravity").fetchall(),
                                                 [("new-allow.test", 4)])
                    self.assertEqual(requests, list(hosts[:2] if error else hosts))
                    self.assertEqual(original, self.base.read_bytes())
                    self.assertEqual(set(self.root.rglob("*")),
                                     before if error else before | {self.result})
                    if error:
                        self.assertFalse(self.result.exists())
                finally:
                    self.result.unlink(missing_ok=True)
