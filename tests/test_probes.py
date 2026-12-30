#!/usr/bin/env python3

import re
import struct
import unittest
from unittest import mock

from pg_lock_tracer.dwarf_sites import ArgLocation, Site
from pg_lock_tracer.pg_lock_tracer import TraceEvents
from pg_lock_tracer.probes import Probe, ProbeSites, debug_symbol_addresses

PROBES = [
    Probe(
        TraceEvents.LOCK,
        "GrantLock",
        "bpf_lock_grant",
        source_file="lock.c",
        args=(("lock", "void *"), ("lockmode", "int")),
    ),
    Probe(TraceEvents.LOCK, "GrantLock", "bpf_lock_grant_end", on_enter=False),
]


def site(address, kind="inlined"):
    return Site(
        "GrantLock",
        address,
        kind,
        (
            ("lock", "void *", ArgLocation("register", register="di")),
            ("lockmode", "int", ArgLocation("unavailable")),
        ),
    )


def symbol_entry(name_offset, address, symbol_type=2):
    """
    An entry of the ELF symbol table (type 2: function, 1: variable)
    """
    return struct.pack("<IBBHQQ", name_offset, symbol_type, 0, 1, address, 0)


def debug_info_with_symbols(symbols):
    """
    A debug file with the given symbols (name -> address)
    """
    names = b"\x00"
    entries = b""
    for name, address in symbols.items():
        entries += symbol_entry(len(names), address)
        names += name.encode() + b"\x00"

    debug_info = mock.Mock(little_endian=True)
    symbol_table = debug_info.get_section_by_name.return_value
    symbol_table.data.return_value = entries
    symbol_table.stringtable.data.return_value = names
    return debug_info


class CallSiteTests(unittest.TestCase):
    def resolve(self, symbols, sites, debug_info=True, debug_symbols=None):
        """
        Resolve the call sites of the probes with the given symbol addresses
        of GrantLock and DWARF call sites. debug_symbols are the symbols of
        the debug information (e.g., of the partial copies GrantLock.part.N).
        """
        tracer = ProbeSites("/bin/postgres", verbose=False)

        resolver = mock.Mock()
        resolver.find_sites.return_value = sites

        def symbol_addresses(_path, regex):
            if re.match(regex, "GrantLock"):
                return [(b"GrantLock", address) for address in symbols]
            return []

        module = "pg_lock_tracer.probes"
        with (
            mock.patch(
                f"{module}.find_debug_info",
                return_value=(
                    debug_info_with_symbols(debug_symbols or {}) if debug_info else None
                ),
            ),
            mock.patch(f"{module}.DwarfSiteResolver", return_value=resolver),
            mock.patch(
                f"{module}.BPF.get_user_functions_and_addresses",
                side_effect=symbol_addresses,
            ),
            mock.patch("builtins.print") as output,
        ):
            code = tracer.resolve(PROBES)

        tracer.printed = [call.args[0] for call in output.call_args_list]
        return tracer, code

    def test_symbol_without_debug_info(self):
        """
        Only the symbol is probed if there is no debug information
        """
        tracer, code = self.resolve([0x100], [], debug_info=False)

        self.assertEqual("", code)
        self.assertListEqual([], tracer.site_probes)
        self.assertSetEqual(set(), tracer.functions_without_symbol)

    def test_symbol_and_inlined_sites(self):
        """
        The symbol is probed and the inlined copies at their call sites
        """
        tracer, code = self.resolve(
            [0x100], [site(0x100, kind="out_of_line"), site(0x200)]
        )

        # The out-of-line copy is covered by the probe on the symbol
        self.assertListEqual([("site_GrantLock_200", 0x200)], tracer.site_probes)
        self.assertIn("handle_lock_grant(ctx, lock, lockmode);", code)
        self.assertSetEqual(set(), tracer.functions_without_symbol)

        # Reading the debug information takes a while
        self.assertTrue(tracer.printed[0].startswith("===> Searching the DWARF"))

    def test_inlined_sites_only(self):
        """
        A function without symbol is probed at its call sites only
        """
        tracer, _ = self.resolve([], [site(0x200), site(0x300)])

        # Both copies read the parameters from the same locations and share
        # one BPF program
        self.assertListEqual(
            [("site_GrantLock_200", 0x200), ("site_GrantLock_200", 0x300)],
            tracer.site_probes,
        )
        self.assertSetEqual({"GrantLock"}, tracer.functions_without_symbol)

        # The fallback to the debug information is announced
        self.assertEqual(
            "===> Function GrantLock not found in the binary (probably "
            "inlined), falling back to the DWARF debug information, this may "
            "take a while",
            tracer.printed[0],
        )

        # The return probe needs the symbol
        self.assertEqual(
            "===> Warning: function GrantLock is completely inlined, the return "
            "of the function (bpf_lock_grant_end) cannot be traced",
            tracer.printed[1],
        )

    def test_partial_copies(self):
        """
        The rest of a partially inlined function (GrantLock.part.0) is not
        probed, the call is reported by the inlined copy already
        """
        tracer, _ = self.resolve(
            [0x100],
            [
                site(0x200),
                site(0x300, kind="out_of_line"),
                site(0x400, kind="out_of_line"),
            ],
            debug_symbols={
                "GrantLock.part.0": 0x300,
                "GrantLock.part.0.cold": 0x400,
                "xGrantLock.part.0": 0x400,
            },
        )

        self.assertListEqual(
            [("site_GrantLock_200", 0x200), ("site_GrantLock_200", 0x400)],
            tracer.site_probes,
        )

    def test_debug_symbol_addresses(self):
        """
        Search functions in the symbol table of the debug information
        """
        debug_info = debug_info_with_symbols({"xGrantLock": 0x400})
        self.assertSetEqual(set(), debug_symbol_addresses(debug_info, "^GrantLock$"))

        # The linker stores a name that is the end of another name only once
        symbol_table = debug_info.get_section_by_name.return_value
        symbol_table.data.return_value += symbol_entry(2, 0x300)
        self.assertSetEqual({0x300}, debug_symbol_addresses(debug_info, "^GrantLock$"))

        # Not a function
        symbol_table.data.return_value += symbol_entry(2, 0x500, symbol_type=1)
        self.assertSetEqual({0x300}, debug_symbol_addresses(debug_info, "^GrantLock$"))

        # Debug information without a symbol table
        debug_info.get_section_by_name.return_value = None
        self.assertSetEqual(set(), debug_symbol_addresses(debug_info, "^GrantLock$"))

    def test_symbol_in_debug_info(self):
        """
        A symbol that is only part of the debug information (stripped binary
        and downloaded debug information) is probed by its address, including
        the return of the function
        """
        for name in ("GrantLock", "GrantLock.lto_priv.0"):
            with self.subTest(name):
                tracer, _ = self.resolve(
                    [],
                    [site(0x100, kind="out_of_line"), site(0x200)],
                    debug_symbols={name: 0x100},
                )

                self.assertSetEqual(set(), tracer.functions_without_symbol)
                self.assertListEqual(
                    [("site_GrantLock_200", 0x200)], tracer.site_probes
                )
                self.assertFalse(any("Warning" in line for line in tracer.printed))

                bpf_instance = mock.Mock()
                with mock.patch(
                    "pg_lock_tracer.probes.BPFHelper.register_ebpf_probe"
                ) as register:
                    tracer.attach(bpf_instance, PROBES)

                register.assert_not_called()
                self.assertListEqual(
                    [
                        mock.call(
                            name="/bin/postgres", addr=0x100, fn_name="bpf_lock_grant"
                        ),
                        mock.call(
                            name="/bin/postgres",
                            addr=0x200,
                            fn_name="site_GrantLock_200",
                        ),
                    ],
                    bpf_instance.attach_uprobe.call_args_list,
                )
                bpf_instance.attach_uretprobe.assert_called_once_with(
                    name="/bin/postgres", addr=0x100, fn_name="bpf_lock_grant_end"
                )

    def test_resolve_symbols_only(self):
        """
        Without the search for inlined copies, the debug information is only
        used if the symbol is not found in the binary
        """
        for symbols, debug_info, expected in (
            ([(b"GrantLock", 0x100)], None, {}),
            ([], debug_info_with_symbols({"GrantLock": 0x100}), {"GrantLock": {0x100}}),
            ([], debug_info_with_symbols({}), None),
            ([], None, None),
        ):
            tracer = ProbeSites("/bin/postgres", verbose=False)
            module = "pg_lock_tracer.probes"
            with (
                self.subTest(symbols=symbols, expected=expected),
                mock.patch(
                    f"{module}.find_debug_info", return_value=debug_info
                ) as find_debug_info,
                mock.patch(f"{module}.DwarfSiteResolver") as resolver,
                mock.patch(
                    f"{module}.BPF.get_user_functions_and_addresses",
                    return_value=symbols,
                ),
            ):
                if expected is None:
                    with self.assertRaisesRegex(ValueError, "debuginfod-urls"):
                        tracer.resolve_symbols_only(PROBES)
                else:
                    tracer.resolve_symbols_only(PROBES)
                    self.assertDictEqual(expected, tracer.debug_symbols)
                    self.assertSetEqual(set(), tracer.functions_without_symbol)

                self.assertEqual(not symbols, find_debug_info.called)
                resolver.assert_not_called()

    def test_no_symbol_and_no_debug_info(self):
        """
        A function without symbol and debug information cannot be traced
        """
        with self.assertRaisesRegex(ValueError, "debug symbols"):
            self.resolve([], [], debug_info=False)

        with self.assertRaisesRegex(ValueError, "or its debug information"):
            self.resolve([], [])

    def test_attach_probes(self):
        """
        Functions without symbol are only attached at their call sites, and
        their return probes are not attached
        """
        tracer, _ = self.resolve([], [site(0x200)])
        bpf_instance = mock.Mock()

        with mock.patch(
            "pg_lock_tracer.probes.BPFHelper.register_ebpf_probe"
        ) as register:
            tracer.attach(bpf_instance, PROBES)

        # Neither the entry nor the return probe is attached to the symbol
        register.assert_not_called()
        bpf_instance.attach_uprobe.assert_called_once_with(
            name="/bin/postgres", addr=0x200, fn_name="site_GrantLock_200"
        )

    def test_attach_failure(self):
        """
        A copy that cannot be probed (e.g., an instruction that uprobes on
        arm64 refuse) is reported and does not stop the tracer
        """
        tracer, _ = self.resolve([], [site(0x200), site(0x300), site(0x400)])
        bpf_instance = mock.Mock()

        def attach_uprobe(name, addr, fn_name):
            if addr in (0x200, 0x400):
                raise Exception(f"Failed to attach BPF program {fn_name} to uprobe")

        bpf_instance.attach_uprobe.side_effect = attach_uprobe

        with mock.patch("builtins.print") as output:
            tracer.attach(bpf_instance, PROBES)

        self.assertEqual(3, bpf_instance.attach_uprobe.call_count)
        self.assertListEqual(
            [
                "===> Warning: GrantLock: 2 copies could not be probed, "
                "calls of these copies are not traced"
            ],
            [call.args[0] for call in output.call_args_list],
        )

    def test_print_probe_details(self):
        """
        The verbose output describes the probes of a function
        """
        inlined = Site(
            "GrantLock",
            0x200,
            "inlined",
            (
                ("lock", "void *", ArgLocation("register", register="r9")),
                ("lockmode", "int", ArgLocation("constant", value=7)),
            ),
            caller="AtPrepare_Locks",
            via=("FastPathGetRelationLockEntry",),
        )

        with mock.patch("builtins.print") as output:
            ProbeSites.print_probe_details(PROBES[0], {0x100}, [inlined], True)

        self.assertListEqual(
            [
                "GrantLock (lock.c):",
                "  probe on the symbol at 0x100 (parameters from the calling convention)",
                "  probe on the inlined copy in AtPrepare_Locks "
                "(via FastPathGetRelationLockEntry) at 0x200: "
                "lock from %r9, lockmode from constant 7",
            ],
            [call.args[0] for call in output.call_args_list],
        )

        with mock.patch("builtins.print") as output:
            ProbeSites.print_probe_details(PROBES[0], {0x100}, [], False)

        self.assertEqual(
            "  inlined copies unknown (no debug information)",
            output.call_args_list[-1].args[0],
        )

    def test_print_call_sites(self):
        """
        The summary of the probes of a function
        """
        for symbols, sites, summary in (
            (
                {0x100},
                [site(0x200), site(0x300)],
                "===> GrantLock: probed on its symbol and at 2 inlined copies "
                "(lockmode unknown at 2 copies)",
            ),
            (
                set(),
                [site(0x200)],
                "===> GrantLock: no symbol, probed at 1 inlined copy "
                "(lockmode unknown at 1 copy)",
            ),
            (
                {0x100},
                [site(0x200, kind="out_of_line")],
                "===> GrantLock: probed on its symbol and at 1 copy "
                "(lockmode unknown at 1 copy)",
            ),
        ):
            with mock.patch("builtins.print") as output:
                ProbeSites.print_call_sites(PROBES[0], symbols, sites)
            output.assert_called_once_with(summary)


TABLE_CLOSE = Probe(
    None,
    "table_close",
    "bpf_table_close",
    source_file="table.c",
    args=(("relation", "void *"), ("lockmode", "int")),
    merged_functions=(("sequence_close", "sequence.c"),),
)


def copy_of(function, address, kind="inlined"):
    return Site(
        function,
        address,
        kind,
        (
            ("relation", "void *", ArgLocation("register", register="di")),
            ("lockmode", "int", ArgLocation("register", register="si")),
        ),
        caller="heap_drop_with_catalog" if kind == "inlined" else None,
    )


class MergedFunctionTests(unittest.TestCase):
    """
    Functions with identical bodies that the compiler merged (e.g.,
    table_close and sequence_close in PostgreSQL 17 with LTO)
    """

    def resolve(self, copies, symbols=(0x100,), debug_info=True, verbose=False):
        """
        Resolve the table_close probe with the given symbol addresses of
        table_close and the DWARF copies of the functions (function name ->
        sites)
        """
        tracer = ProbeSites("/bin/postgres", verbose=verbose)
        resolver = mock.Mock()
        resolver.find_sites.side_effect = lambda function, _source, _args: list(
            copies.get(function, [])
        )

        def symbol_addresses(_path, regex):
            if re.match(regex, "table_close"):
                return [(b"table_close", address) for address in symbols]
            return []

        module = "pg_lock_tracer.probes"
        with (
            mock.patch(
                f"{module}.find_debug_info",
                return_value=debug_info_with_symbols({}) if debug_info else None,
            ),
            mock.patch(f"{module}.DwarfSiteResolver", return_value=resolver),
            mock.patch(
                f"{module}.BPF.get_user_functions_and_addresses",
                side_effect=symbol_addresses,
            ),
            mock.patch("builtins.print") as output,
        ):
            code = tracer.resolve([TABLE_CLOSE])

        # Without the progress message
        tracer.printed = [
            call.args[0]
            for call in output.call_args_list
            if not call.args[0].startswith("===> Searching")
        ]
        tracer.resolver = resolver
        return tracer, code

    def test_merged_copies(self):
        """
        Without copies of table_close in the debug information, the copies of
        sequence_close are probed (including its out-of-line copy, which has
        its own symbol)
        """
        tracer, code = self.resolve(
            {
                "sequence_close": [
                    copy_of("sequence_close", 0x200),
                    copy_of("sequence_close", 0x300, "out_of_line"),
                ]
            }
        )

        # Both copies read the parameters from the same registers and share
        # one BPF function
        self.assertListEqual(
            [("site_sequence_close_200", 0x200), ("site_sequence_close_200", 0x300)],
            tracer.site_probes,
        )
        self.assertIn("handle_table_close(ctx, relation, lockmode);", code)
        self.assertDictEqual(
            {0x200: "table_close", 0x300: "table_close"}, tracer.site_functions
        )
        self.assertListEqual(
            [
                "===> table_close: probed on its symbol and at 2 copies of "
                "sequence_close (merged with table_close by the compiler)"
            ],
            tracer.printed,
        )

    def test_own_copies(self):
        """
        If table_close has copies in the debug information (no merge, e.g., a
        debug build), sequence_close is not probed
        """
        tracer, _ = self.resolve(
            {
                "table_close": [copy_of("table_close", 0x100, "out_of_line")],
                "sequence_close": [copy_of("sequence_close", 0x200)],
            }
        )

        self.assertListEqual([], tracer.site_probes)
        searched = [call.args[0] for call in tracer.resolver.find_sites.call_args_list]
        self.assertListEqual(["table_close"], searched)
        self.assertListEqual([], tracer.printed)

    def test_no_copies(self):
        """
        A function with a symbol but no copies in the debug information was
        probably merged with a function that is not known, which is reported
        """
        tracer, _ = self.resolve({})

        self.assertListEqual([], tracer.site_probes)
        self.assertEqual(1, len(tracer.printed))
        self.assertIn("table_close has no copies in the debug", tracer.printed[0])

        # Without debug information, nothing is known about the copies
        tracer, _ = self.resolve({}, debug_info=False)
        self.assertFalse(any("Warning" in line for line in tracer.printed))

    def test_probe_details(self):
        """
        The verbose output names the function the copies belong to
        """
        tracer, _ = self.resolve(
            {
                "sequence_close": [
                    copy_of("sequence_close", 0x200),
                    copy_of("sequence_close", 0x300, "out_of_line"),
                ]
            },
            verbose=True,
        )

        self.assertIn(
            "  probe on the inlined copy of sequence_close in heap_drop_with_catalog "
            "at 0x200: relation from %rdi, lockmode from %rsi",
            tracer.printed,
        )
        self.assertIn(
            "  probe on the copy of sequence_close at 0x300: "
            "relation from %rdi, lockmode from %rsi",
            tracer.printed,
        )
