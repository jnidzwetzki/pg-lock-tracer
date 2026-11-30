#!/usr/bin/env python3

import re
import unittest
from unittest import mock

from pg_lock_tracer.dwarf_sites import ArgLocation, Site
from pg_lock_tracer.pg_lock_tracer import TraceEvents
from pg_lock_tracer.probes import Probe, ProbeSites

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


class CallSiteTests(unittest.TestCase):
    def resolve(self, symbols, sites, debug_info=True, part_symbols=()):
        """
        Resolve the call sites of the probes with the given symbol addresses
        (of GrantLock and of its partial copies GrantLock.part.N) and DWARF
        call sites
        """
        tracer = ProbeSites("/bin/postgres", verbose=False)

        resolver = mock.Mock()
        resolver.find_sites.return_value = sites

        def symbol_addresses(_path, regex):
            if re.match(regex, "GrantLock"):
                return [(b"GrantLock", address) for address in symbols]
            if re.match(regex, "GrantLock.part.0"):
                return [(b"GrantLock.part.0", address) for address in part_symbols]
            return []

        module = "pg_lock_tracer.probes"
        with (
            mock.patch(
                f"{module}.find_debug_info",
                return_value=object() if debug_info else None,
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
            [site(0x200), site(0x300, kind="out_of_line")],
            part_symbols=[0x300],
        )

        self.assertListEqual([("site_GrantLock_200", 0x200)], tracer.site_probes)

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
