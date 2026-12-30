"""
Tests of the download of debug information with debuginfod. The files are
provided by a local HTTP server and downloaded with libdebuginfod.
"""

import ctypes
import http.server
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from elftools.elf.elffile import ELFFile

from pg_lock_tracer import (
    debuginfod,
    pg_lock_tracer,
    pg_row_lock_tracer,
    pg_spinlock_delay_tracer,
)
from pg_lock_tracer.dwarf_sites import DwarfSiteResolver, find_debug_info
from tests.test_dwarf_sites import FIXTURE, GRANT_ARGS


def library_installed():
    try:
        ctypes.CDLL(debuginfod.LIBRARY)
    except OSError:
        return False
    return True


def run(*command, cwd):
    subprocess.run([str(part) for part in command], check=True, cwd=cwd)


def build_id(path):
    with path.open("rb") as file:
        notes = ELFFile(file).get_section_by_name(".note.gnu.build-id")
        return next(notes.iter_notes())["n_desc"]


class DebuginfodServer:
    """
    A HTTP server that provides files (build-id -> content) like debuginfod
    and records the requested build-ids
    """

    def __init__(self):
        self.files = {}
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                _, _, requested, _ = self.path.split("/")
                outer.requests.append(requested)
                content = outer.files.get(requested)
                self.send_response(200 if content else 404)
                self.send_header("Content-Length", str(len(content or b"")))
                self.end_headers()
                self.wfile.write(content or b"")

            def log_message(self, format, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@unittest.skipUnless(library_installed(), "needs libdebuginfod")
@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class DownloadTests(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.directory = Path(tmpdir.name)
        self.debug_dir = self.directory / "debug"

        self.server = DebuginfodServer()
        self.addCleanup(self.server.close)

        environment = {
            "DEBUGINFOD_URLS": self.server.url,
            "DEBUGINFOD_CACHE_PATH": str(self.directory / "cache"),
            "no_proxy": "127.0.0.1",
        }
        for patch in (
            mock.patch.dict(os.environ, environment),
            mock.patch("pg_lock_tracer.dwarf_sites.DEBUG_DIR", self.debug_dir),
        ):
            patch.start()
            self.addCleanup(patch.stop)

        output = mock.patch("pg_lock_tracer.debuginfod._printerr")
        self.printed = output.start()
        self.addCleanup(output.stop)

    def compile(self, name):
        # The additional variable leads to a different build-id per name
        (self.directory / "fixture.c").write_text(f"{FIXTURE}\nint {name};\n")
        run(
            *("gcc", "-O2", "-g", "-Wl,--build-id", "-o", name, "fixture.c"),
            cwd=self.directory,
        )
        return self.directory / name

    def split(self, binary):
        """
        Move the debug information of the binary into a separate file
        """
        debug_file = binary.with_suffix(".debug")
        run("objcopy", "--only-keep-debug", binary, debug_file, cwd=self.directory)
        run("strip", "--strip-all", binary, cwd=self.directory)
        return debug_file

    def install(self, debug_file):
        """
        Install the debug file in the build-id based path
        """
        name = build_id(debug_file)
        path = self.debug_dir / ".build-id" / name[:2] / f"{name[2:]}.debug"
        path.parent.mkdir(parents=True)
        shutil.copy(debug_file, path)

    def assert_sites_found(self, binary):
        resolver = DwarfSiteResolver(find_debug_info(binary), binary)
        sites = resolver.find_sites("grant", "fixture.c", GRANT_ARGS)
        self.assertEqual(3, len(sites))

    def messages(self):
        return [call.args[0] for call in self.printed.call_args_list]

    def test_download(self):
        """
        The debug information is downloaded if it is not installed
        """
        binary = self.compile("fixture")
        debug_file = self.split(binary)
        self.server.files[build_id(binary)] = debug_file.read_bytes()

        # The debug information is opened several times by the tracer
        self.assert_sites_found(binary)
        self.assert_sites_found(binary)

        self.assertListEqual([build_id(binary)], self.server.requests)
        self.assertEqual(1, len(self.messages()))
        self.assertIn(self.server.url, self.messages()[0])

    def test_not_enabled(self):
        """
        No server is contacted unless DEBUGINFOD_URLS is set
        """
        binary = self.compile("fixture")
        debug_file = self.split(binary)
        self.server.files[build_id(binary)] = debug_file.read_bytes()

        with mock.patch.dict(os.environ):
            for urls in (None, "", " "):
                if urls is None:
                    del os.environ["DEBUGINFOD_URLS"]
                else:
                    os.environ["DEBUGINFOD_URLS"] = urls
                self.assertIsNone(find_debug_info(binary))

        self.assertListEqual([], self.server.requests)
        self.assertListEqual([], self.messages())

    def test_installed_debug_info(self):
        """
        Installed debug information is preferred
        """
        binary = self.compile("fixture")
        self.install(self.split(binary))

        self.assert_sites_found(binary)
        self.assertListEqual([], self.server.requests)

    def test_not_found(self):
        """
        The servers do not provide the debug information of the binary
        """
        binary = self.compile("fixture")
        self.split(binary)

        self.assertIsNone(find_debug_info(binary))
        self.assertIn("did not provide the file", self.messages()[-1])

    def test_unexpected_file(self):
        """
        A response that is not the requested debug file is ignored
        """
        binary = self.compile("fixture")
        self.split(binary)
        other_binary = self.compile("other")
        run("objcopy", "--remove-section=.note.gnu.build-id", other_binary, cwd="/")

        for name, content in (
            ("html", b"<html>Login</html>"),
            ("elf", other_binary.read_bytes()),
        ):
            with self.subTest(name):
                self.server.files[build_id(binary)] = content
                cache = str(self.directory / f"cache_{name}")
                debuginfod._download.cache_clear()
                with mock.patch.dict(os.environ, {"DEBUGINFOD_CACHE_PATH": cache}):
                    self.assertIsNone(find_debug_info(binary))

        self.assertEqual(2, len(self.server.requests))

    @unittest.skipUnless(shutil.which("dwz"), "needs dwz")
    def test_supplementary_file(self):
        """
        The supplementary file of debug information compressed with dwz is
        downloaded as well, also if only the debug file is installed
        """
        binaries = [self.compile(f"fixture{i}") for i in range(2)]
        self.assertNotEqual(*map(build_id, binaries))
        debug_files = [self.split(binary) for binary in binaries]
        run(
            *("dwz", "-m", "common", "-M", "/usr/lib/debug/.dwz/missing.debug"),
            *debug_files,
            cwd=self.directory,
        )
        common = self.directory / "common"

        for binary, debug_file in zip(binaries, debug_files, strict=True):
            self.server.files[build_id(binary)] = debug_file.read_bytes()

        # The debug information is unusable without the supplementary file
        self.assertIsNone(find_debug_info(binaries[0]))
        self.assertListEqual(
            [build_id(binaries[0]), build_id(common)], self.server.requests
        )

        self.server.files[build_id(common)] = common.read_bytes()
        os.environ["DEBUGINFOD_CACHE_PATH"] = str(self.directory / "cache2")
        debuginfod._download.cache_clear()
        self.assert_sites_found(binaries[0])

        self.server.requests.clear()
        os.environ["DEBUGINFOD_CACHE_PATH"] = str(self.directory / "cache3")
        debuginfod._download.cache_clear()
        self.install(debug_files[1])
        self.assert_sites_found(binaries[1])
        self.assertListEqual([build_id(common)], self.server.requests)


class ClientTests(unittest.TestCase):
    def test_missing_library(self):
        """
        A missing libdebuginfod is reported
        """
        with (
            mock.patch.dict(os.environ, {"DEBUGINFOD_URLS": "http://missing-library"}),
            mock.patch.object(debuginfod, "LIBRARY", "libmissing.so"),
            mock.patch.object(debuginfod, "_printerr") as output,
        ):
            self.assertIsNone(debuginfod.find_debug_file("00"))

        self.assertIn("libmissing.so is not installed", output.call_args.args[0])

    def test_interrupt_handler(self):
        """
        Ctrl-C terminates the process during the download, unless the signal
        is ignored
        """
        handler = signal.getsignal(signal.SIGINT)
        self.addCleanup(signal.signal, signal.SIGINT, handler)

        for before, during in (
            (signal.default_int_handler, signal.SIG_DFL),
            (signal.SIG_IGN, signal.SIG_IGN),
        ):
            signal.signal(signal.SIGINT, before)
            with debuginfod._default_interrupt_handler():
                self.assertEqual(during, signal.getsignal(signal.SIGINT))
            self.assertEqual(before, signal.getsignal(signal.SIGINT))

    def test_option(self):
        """
        --debuginfod-urls overrides the environment variable
        """
        for module, tracer in (
            (pg_lock_tracer, "PGLockTracer"),
            (pg_row_lock_tracer, "PGRowLockTracer"),
            (pg_spinlock_delay_tracer, "PGSpinDelayTracer"),
        ):
            for option, expected in (
                ([], "http://environment"),
                (["--debuginfod-urls", "http://a http://b"], "http://a http://b"),
                (["--debuginfod-urls", ""], ""),
            ):
                with (
                    self.subTest(tracer=tracer, option=option),
                    mock.patch.dict(
                        os.environ, {"DEBUGINFOD_URLS": "http://environment"}
                    ),
                    mock.patch("sys.argv", ["tracer", "-x", "/", "--dry-run", *option]),
                    mock.patch.object(module, tracer),
                ):
                    module.main()
                    self.assertEqual(expected, os.environ["DEBUGINFOD_URLS"])


if __name__ == "__main__":
    unittest.main()
