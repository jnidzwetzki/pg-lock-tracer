#!/usr/bin/env python3

import argparse
import re
import unittest
from unittest import mock

from pg_lock_tracer.helper import BPFHelper, LostEventsReporter, PostgreSQLLockHelper


class UNITTests(unittest.TestCase):
    def test_encode_locks(self):
        """
        Test the encoding of locks
        """
        my_locks = [
            "NoLock",
            "AccessShareLock",
            "ShareRowExclusiveLock",
            "AccessExclusiveLock",
        ]

        my_locks_numeric = list(map(PostgreSQLLockHelper.lock_type_to_int, my_locks))

        # Test conversion was ok
        self.assertListEqual([0, 1, 6, 8], my_locks_numeric)

    def test_lock_type_to_str(self):
        """
        Test the conversion of numeric lock values into names
        """
        self.assertEqual("NoLock", PostgreSQLLockHelper.lock_type_to_str(0))
        self.assertEqual(
            "AccessExclusiveLock", PostgreSQLLockHelper.lock_type_to_str(8)
        )

        # Lock mode not available (e.g., optimized out at an inlined call site)
        self.assertEqual(
            "Unknown",
            PostgreSQLLockHelper.lock_type_to_str(
                PostgreSQLLockHelper.UNKNOWN_LOCK_TYPE
            ),
        )

        with self.assertRaises(ValueError):
            PostgreSQLLockHelper.lock_type_to_str(42)

    def encode_and_decode_locks(self, locks):
        """
        Decode and encode the list of locks and test for errors
        """

        # Convert into numeric values
        my_locks_numeric = list(map(PostgreSQLLockHelper.lock_type_to_int, locks))

        # Encode and decode into single value
        single_value = PostgreSQLLockHelper.encode_locks_into_value(my_locks_numeric)
        decoded_locks = PostgreSQLLockHelper.decode_locks_from_value(single_value)

        decoded_my_locks = list(
            map(PostgreSQLLockHelper.lock_type_to_str, decoded_locks)
        )
        self.assertListEqual(locks, decoded_my_locks)

    def test_parse_lock_decoding_and_encoding0(self):
        """
        Test encoding and decoding of locks into a single value
        """

        my_locks = [
            "AccessExclusiveLock",
        ]

        self.encode_and_decode_locks(my_locks)

    def test_parse_lock_decoding_and_encoding1(self):
        """
        Test encoding and decoding of locks into a single value
        """

        my_locks = [
            "NoLock",
            "AccessShareLock",
            "ShareRowExclusiveLock",
            "AccessExclusiveLock",
        ]

        self.encode_and_decode_locks(my_locks)

    def test_parse_lock_decoding_and_encoding2(self):
        """
        Test encoding and decoding of locks into a single value
        """

        my_locks = ["NoLock"]

        self.encode_and_decode_locks(my_locks)

    def test_parse_lock_decoding_and_encoding3(self):
        """
        Test encoding and decoding of locks into a single value
        """

        my_locks = []

        self.encode_and_decode_locks(my_locks)

    def test_parse_lock_decoding_and_encoding_dup(self):
        """
        Test encoding and decoding with duplicates
        """

        my_locks = [
            "AccessShareLock",
            "AccessShareLock",
            "AccessShareLock",
            "ShareRowExclusiveLock",
            "ShareRowExclusiveLock",
        ]

        my_locks_numeric = list(map(PostgreSQLLockHelper.lock_type_to_int, my_locks))

        # Encode and decode into single value
        single_value = PostgreSQLLockHelper.encode_locks_into_value(my_locks_numeric)
        decoded_locks = PostgreSQLLockHelper.decode_locks_from_value(single_value)

        decoded_my_locks = list(
            map(PostgreSQLLockHelper.lock_type_to_str, decoded_locks)
        )

        # Only unique values are present
        self.assertListEqual([my_locks[0], my_locks[4]], decoded_my_locks)

    def test_raise_open_files_limit(self):
        """
        Raise the soft limit of open files to the hard limit if needed
        """
        module = "pg_lock_tracer.helper.resource"

        # The soft limit is sufficient
        with (
            mock.patch(f"{module}.getrlimit", return_value=(1024, 4096)),
            mock.patch(f"{module}.setrlimit") as setrlimit,
        ):
            BPFHelper.raise_open_files_limit(512)
        setrlimit.assert_not_called()

        # The soft limit is raised to the hard limit
        with (
            mock.patch(f"{module}.getrlimit", return_value=(1024, 4096)),
            mock.patch(f"{module}.setrlimit") as setrlimit,
        ):
            BPFHelper.raise_open_files_limit(2000)
        setrlimit.assert_called_once_with(mock.ANY, (4096, 4096))

        # The hard limit is too low
        with (
            mock.patch(f"{module}.getrlimit", return_value=(1024, 1500)),
            mock.patch(f"{module}.setrlimit") as setrlimit,
            self.assertRaisesRegex(ValueError, "ulimit -n"),
        ):
            BPFHelper.raise_open_files_limit(2000)
        setrlimit.assert_not_called()

    def test_symbol_regex(self):
        """
        The symbol and its LTO renamed copy match, other copies do not
        """
        regex = BPFHelper.symbol_regex("exec_simple_query")

        for name in ("exec_simple_query", "exec_simple_query.lto_priv.0"):
            self.assertTrue(re.match(regex, name), name)

        for name in (
            "exec_simple_query.lto_priv.0.cold",
            "exec_simple_query.cold",
            "exec_simple_query.isra.0",
            "exec_simple_query.constprop.0",
            "exec_simple_query.part.0",
            "exec_simple_query_x",
            "my_exec_simple_query",
        ):
            self.assertFalse(re.match(regex, name), name)

    def test_buffer_size(self):
        """
        The buffer size (in MiB) must be a power of two
        """
        for value in ("1", "32", "256"):
            self.assertEqual(int(value), BPFHelper.buffer_size(value))

        for value in ("0", "-1", "3", "48", "abc", ""):
            with self.assertRaisesRegex(argparse.ArgumentTypeError, "power of two"):
                BPFHelper.buffer_size(value)

    def test_buffer_size_argument(self):
        """
        The --buffer-size option has a default and rejects invalid values
        """
        parser = argparse.ArgumentParser()
        BPFHelper.add_buffer_size_argument(parser)

        self.assertEqual(
            BPFHelper.DEFAULT_BUFFER_SIZE_MIB, parser.parse_args([]).buffer_size
        )
        self.assertEqual(64, parser.parse_args(["--buffer-size", "64"]).buffer_size)

        with (
            mock.patch("sys.stderr"),
            self.assertRaises(SystemExit),
        ):
            parser.parse_args(["--buffer-size", "48"])

    def test_buffer_pages(self):
        """
        The buffer size in MiB is converted into pages of the system
        """
        module = "pg_lock_tracer.helper.os.sysconf"

        with mock.patch(module, return_value=4096):
            self.assertEqual(8192, BPFHelper.buffer_pages(32))
            self.assertEqual(256, BPFHelper.buffer_pages(1))

        # arm64 kernels with 64K pages
        with mock.patch(module, return_value=65536):
            self.assertEqual(512, BPFHelper.buffer_pages(32))

    def test_create_bpf_instance(self):
        """
        The buffer size is passed as PAGE_CNT, loading errors on kernels
        without ring buffer support are explained
        """
        module = "pg_lock_tracer.helper"

        with (
            mock.patch(f"{module}.BPF") as bpf,
            mock.patch(f"{module}.os.sysconf", return_value=4096),
        ):
            BPFHelper.create_bpf_instance("text", ["-Wno-x"], 32, usdt_contexts=[])
        bpf.assert_called_once_with(
            text="text", cflags=["-Wno-x", "-DPAGE_CNT=8192"], usdt_contexts=[]
        )

        # Loading fails on an old kernel
        with (
            mock.patch(f"{module}.BPF", side_effect=Exception("map error")),
            mock.patch(f"{module}.platform.release", return_value="5.4.0-42-generic"),
            self.assertRaisesRegex(ValueError, "requires Linux 5.8 or newer"),
        ):
            BPFHelper.create_bpf_instance("text", [], 32)

        # Loading fails on a new kernel: the original error is raised
        with (
            mock.patch(f"{module}.BPF", side_effect=Exception("map error")),
            mock.patch(f"{module}.platform.release", return_value="6.12.0-amd64"),
            self.assertRaisesRegex(Exception, "map error"),
        ):
            BPFHelper.create_bpf_instance("text", [], 32)

    def test_kernel_version(self):
        """
        Parse the version of the running kernel
        """
        module = "pg_lock_tracer.helper.platform.release"

        with mock.patch(module, return_value="6.12.117+deb13-amd64"):
            self.assertEqual((6, 12), BPFHelper.kernel_version())

        with mock.patch(module, return_value="4.18.0-553.el8_10.x86_64"):
            self.assertEqual((4, 18), BPFHelper.kernel_version())

        with mock.patch(module, return_value="unknown"):
            self.assertIsNone(BPFHelper.kernel_version())

    def test_lost_events_reporter(self):
        """
        Lost events are reported once per increase and in total on exit
        """
        lost = mock.Mock(value=0)
        bpf_instance = {"lost_events": {0: lost}}
        reporter = LostEventsReporter(bpf_instance, 32)

        with mock.patch("builtins.print") as output:
            # No lost events, no warning
            reporter.check()
            reporter.summary(statistics=True)
            output.assert_not_called()

            # Lost events are reported with a larger buffer size as hint
            lost.value = 5
            reporter.check()
            self.assertEqual(1, output.call_count)
            message = output.call_args.args[0]
            self.assertIn("5 events lost", message)
            self.assertIn("--buffer-size 64", message)
            self.assertIn("current: 32 MiB", message)

            # Unchanged: no new warning
            reporter.check()
            self.assertEqual(1, output.call_count)

            # Only the new lost events are reported
            lost.value = 7
            reporter.check()
            self.assertEqual(2, output.call_count)
            self.assertIn("2 events lost", output.call_args.args[0])

            # The total is printed on exit
            reporter.summary(statistics=True)
            self.assertEqual(3, output.call_count)
            message = output.call_args.args[0]
            self.assertIn("7 events were lost in total", message)
            self.assertIn("statistics are based on incomplete data", message)
