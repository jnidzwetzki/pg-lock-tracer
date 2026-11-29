#!/usr/bin/env python3
#
# Check that the DWARF debug information of a PostgreSQL binary lists inlined
# call sites of the functions probed by pg_lock_tracer and
# pg_spinlock_delay_tracer. Used by the CI to ensure that the release build
# jobs test an optimized build.
###############################################

import sys

from pg_lock_tracer.dwarf_sites import DwarfSiteResolver, find_debug_info
from pg_lock_tracer.pg_lock_tracer import PROBES
from pg_lock_tracer.pg_spinlock_delay_tracer import PROBES as SPINLOCK_PROBES

debug_info = find_debug_info(sys.argv[1])

if debug_info is None:
    sys.exit(f"No debug information found for {sys.argv[1]}")

resolver = DwarfSiteResolver(debug_info, sys.argv[1])
inlined_sites = 0

for probe in PROBES + SPINLOCK_PROBES:
    if not probe.on_enter:
        continue

    for site in resolver.find_sites(probe.function, probe.source_file, probe.args):
        unavailable = ", ".join(site.unavailable_args) or "-"
        print(
            f"{probe.function:30} {site.kind:12} {site.address:#x} "
            f"(unavailable: {unavailable})"
        )

        if site.kind == "inlined":
            inlined_sites += 1

if inlined_sites == 0:
    sys.exit("No inlined call sites found, is this an optimized build?")

print(f"Found {inlined_sites} inlined call sites")
