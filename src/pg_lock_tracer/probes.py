"""
Probes for PostgreSQL functions, which work with optimized builds

A function is probed on its symbol (a uprobe) and, if DWARF debug
information is available, at its copies that are not covered by the symbol
(e.g., inlined copies, see dwarf_sites.py). Functions that are inlined
completely (no symbol) are probed at their copies only.
"""

import re
from enum import IntEnum
from typing import NamedTuple

from bcc import BPF

from pg_lock_tracer.dwarf_sites import DwarfSiteResolver, find_debug_info, render_sites
from pg_lock_tracer.helper import BPFHelper


def _plural(count, singular, plural):
    return singular if count == 1 else plural


class Probe(NamedTuple):
    """
    A probe for a PostgreSQL function. Entry probes are implemented in the BPF
    program as a handler (handle_*) that receives the function parameters
    listed in args as (DWARF parameter name, C type) and a wrapper (bpf_*) that
    reads them according to the calling convention. The source_file is used to
    find the inlined call sites of the function in the DWARF debug information.
    The trace_event is the event type of the tracer (e.g., for filtering), if
    any.
    """

    trace_event: IntEnum | None
    function: str
    bpf_fn: str
    on_enter: bool = True
    source_file: str | None = None
    args: tuple[tuple[str, str], ...] = ()

    @property
    def handler(self):
        return "handle_" + self.bpf_fn.removeprefix("bpf_")


class ProbeSites:
    """
    Resolve and attach the probes of PostgreSQL functions. resolve() returns
    the BPF code of the probes at the copies of the functions (which replaces
    the __SITE_PROBES__ placeholder of the BPF program), attach() attaches
    all probes after the BPF program is compiled.
    """

    def __init__(self, path, verbose):
        self.path = path
        self.verbose = verbose

        # The functions that have no symbol (completely inlined)
        self.functions_without_symbol = set()

        # The probes at the copies as (BPF function name, address)
        self.site_probes = []

        # Map: address of a copy -> name of the function
        self.site_functions = {}

    def resolve_symbols(self, probes):
        """
        Resolve the symbols of the probed functions. Returns a map of the
        function names to the addresses of their symbols and collects the
        functions without symbol (completely inlined functions).
        """
        self.functions_without_symbol = set()
        symbols = {}

        for probe in probes:
            if probe.function in symbols:
                continue

            symbols[probe.function] = {
                address
                for _, address in BPF.get_user_functions_and_addresses(
                    self.path, BPFHelper.symbol_regex(probe.function)
                )
            }

            if not symbols[probe.function] and not self.functions_without_symbol:
                print(
                    f"===> Function {probe.function} not found in the binary "
                    "(probably inlined), falling back to the DWARF debug "
                    "information, this may take a while"
                )

            if not symbols[probe.function]:
                self.functions_without_symbol.add(probe.function)

        # An inlined copy has no return, return probes need the symbol
        for probe in probes:
            if not probe.on_enter and probe.function in self.functions_without_symbol:
                print(
                    f"===> Warning: function {probe.function} is completely "
                    f"inlined, the return of the function ({probe.bpf_fn}) "
                    "cannot be traced"
                )

        return symbols

    def resolve(self, probes):
        """
        Find the call sites of the probed functions that are not covered by a
        probe on the function symbol (e.g., inlined copies of the function) in
        the DWARF debug information. Returns the BPF code of the probes for
        these call sites.
        """
        sites = []
        entry_probes = [probe for probe in probes if probe.on_enter]

        # Resolve the symbols first, this is fast
        symbols = self.resolve_symbols(probes)

        debug_info = find_debug_info(self.path)

        if debug_info is None:
            print(
                f"===> No debug information found for {self.path}, "
                "calls of inlined functions are not traced"
            )
        else:
            if not self.functions_without_symbol:
                print(
                    "===> Searching the DWARF debug information for inlined "
                    "copies of the probed functions, this may take a while"
                )
            resolver = DwarfSiteResolver(debug_info, self.path)

        for probe in entry_probes:
            symbol_addresses = symbols[probe.function]

            probe_sites = []
            if debug_info is not None:
                covered = symbol_addresses | self.partial_copies(probe.function)
                probe_sites = [
                    site
                    for site in resolver.find_sites(
                        probe.function, probe.source_file, probe.args
                    )
                    if site.address not in covered
                ]

            if not symbol_addresses and not probe_sites:
                if debug_info is None:
                    raise ValueError(
                        f"Unable to locate function {probe.function} in "
                        f"{self.path}. The function is probably inlined, "
                        "install the debug symbols of PostgreSQL (e.g., "
                        "postgresql-NN-dbgsym) or use a build with debug "
                        "information (-g)"
                    )
                raise ValueError(
                    f"Unable to locate function {probe.function} in "
                    f"{self.path} or its debug information"
                )

            if self.verbose:
                ProbeSites.print_probe_details(
                    probe, symbol_addresses, probe_sites, debug_info is not None
                )
            elif probe_sites:
                ProbeSites.print_call_sites(probe, symbol_addresses, probe_sites)

            sites.extend((site, probe.handler) for site in probe_sites)

        site_probes, self.site_probes = render_sites(sites)
        self.site_functions = {site.address: site.function for site, _ in sites}
        return site_probes

    def partial_copies(self, function):
        """
        The addresses of the partial copies of a function. With partial
        inlining, GCC inlines the beginning of a function (e.g., a check
        whether there is anything to do) into the callers, which call the
        rest of the function (function.part.N). The rest looks like an
        out-of-line copy in the DWARF debug information, but probing it would
        report a call that is already reported by the inlined copy again.
        """
        return {
            address
            for _, address in BPF.get_user_functions_and_addresses(
                self.path, rf"^{re.escape(function)}\.part\.\d+$"
            )
        }

    @staticmethod
    def print_call_sites(probe, symbol_addresses, sites):
        """
        Print a summary of how a function is probed, e.g., 'GrantLock: probed
        on its symbol and at 5 inlined copies'
        """
        unavailable = {}
        for site in sites:
            for arg in site.unavailable_args:
                unavailable[arg] = unavailable.get(arg, 0) + 1

        # Copies are inlined copies or clones (e.g., GrantLock.isra.0)
        inlined = "inlined " if all(site.kind == "inlined" for site in sites) else ""
        copies = f"{len(sites)} {inlined}{_plural(len(sites), 'copy', 'copies')}"

        if symbol_addresses:
            summary = f"===> {probe.function}: probed on its symbol and at {copies}"
        else:
            summary = f"===> {probe.function}: no symbol, probed at {copies}"

        if unavailable:
            details = ", ".join(
                f"{arg} unknown at {count} {_plural(count, 'copy', 'copies')}"
                for arg, count in unavailable.items()
            )
            summary += f" ({details})"

        print(summary)

    @staticmethod
    def print_probe_details(probe, symbol_addresses, sites, debug_info):
        """
        Print how a function is probed: on its symbol and/or at the call sites
        of its copies, and where the parameters are read from
        """
        print(f"{probe.function} ({probe.source_file}):")

        if symbol_addresses:
            addresses = ", ".join(
                f"{address:#x}" for address in sorted(symbol_addresses)
            )
            print(
                f"  probe on the symbol at {addresses} "
                "(parameters from the calling convention)"
            )
        else:
            print("  no symbol, the function is completely inlined")

        for site in sites:
            if site.kind == "inlined":
                copy = (
                    f"inlined copy in {site.caller}" if site.caller else "inlined copy"
                )
                if site.via:
                    copy += f" (via {', '.join(site.via)})"
            else:
                copy = "copy"

            details = ", ".join(
                f"{name} from {location.describe(site.caller, site.arch)}"
                for name, _, location in site.args
            )
            details = f": {details}" if details else ""
            print(f"  probe on the {copy} at {site.address:#x}{details}")

        if not sites:
            if debug_info:
                print("  no inlined copies")
            else:
                print("  inlined copies unknown (no debug information)")

    def attach(self, bpf_instance, probes):
        """
        Attach the probes on the symbols and at the copies found by resolve()
        """
        # Two file descriptors per probe (BPF program and perf event), plus
        # the descriptors used otherwise
        count = len(probes) + len(self.site_probes)
        BPFHelper.raise_open_files_limit(2 * count + 256)

        for probe in probes:
            # Functions without symbol are probed at their call sites only, a
            # return probe is not possible (see resolve)
            if probe.function in self.functions_without_symbol:
                continue

            BPFHelper.register_ebpf_probe(
                self.path,
                bpf_instance,
                BPFHelper.symbol_regex(probe.function),
                probe.bpf_fn,
                self.verbose,
                probe.on_enter,
            )

        self.attach_site_probes(bpf_instance)

    def attach_site_probes(self, bpf_instance):
        """
        Attach the probes at the copies of the functions. A copy that cannot
        be probed does not stop the tracer, since the other copies can still
        be traced. For example, uprobes on arm64 refuse some instructions
        (e.g., exclusive loads and stores), which can be the first
        instruction of an inlined copy.
        """
        # Map: function name -> addresses of the copies that are not probed
        failed = {}
        failed_entries = []

        for fn_name, address in self.site_probes:
            try:
                bpf_instance.attach_uprobe(
                    name=self.path, addr=address, fn_name=fn_name
                )
            except Exception as error:
                # BCC raises a plain Exception if a probe cannot be attached
                if self.verbose:
                    print(
                        f"Unable to attach {fn_name} at address {address:#x}: {error}"
                    )

                # The probe that stores parameters for the copies at the
                # entry of the containing function (DW_OP_entry_value)
                if fn_name.startswith("entry_value_"):
                    failed_entries.append(address)
                else:
                    function = self.site_functions.get(address, fn_name)
                    failed.setdefault(function, []).append(address)
                continue

            if self.verbose:
                print(f"Attaching {fn_name} at address {address:#x}")

        for function, addresses in failed.items():
            count = len(addresses)
            print(
                f"===> Warning: {function}: {count} "
                f"{_plural(count, 'copy', 'copies')} could not be probed, "
                "calls of these copies are not traced"
            )

        for address in failed_entries:
            print(
                f"===> Warning: unable to probe the function entry at {address:#x}, "
                "parameters read from there are shown as unknown"
            )
