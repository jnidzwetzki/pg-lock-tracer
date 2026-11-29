#!/usr/bin/env python3

import re
import unittest
from unittest import mock

from pg_lock_tracer.helper import BPFHelper, PostgreSQLLockHelper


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
