#!/usr/bin/env python3
#
# PostgreSQL spinlock delay tracer.
#
###############################################

import argparse
import sys

from pg_lock_tracer import __version__, debuginfod
from pg_lock_tracer.helper import BPFHelper, LostEventsReporter
from pg_lock_tracer.probes import Probe, ProbeSites

EXAMPLES = """examples:
# Trace spin delays of the given PostgreSQL binary
pg_spinlock_delay_tracer -x /home/jan/postgresql-sandbox/bin/REL_14_9_DEBUG/bin/postgres

# Trace spin delays of the PID 1234
pg_spinlock_delay_tracer -p 1234 -x /home/jan/postgresql-sandbox/bin/REL_14_9_DEBUG/bin/postgres

# Trace spin delays of the PID 1234 and 5678
pg_spinlock_delay_tracer -p 1234 -p 5678 -x /home/jan/postgresql-sandbox/bin/REL_14_9_DEBUG/bin/postgres

# Trace spin delays of the PID 1234 and be verbose
pg_spinlock_delay_tracer -p 1234 -x /home/jan/postgresql-sandbox/bin/REL_14_9_DEBUG/bin/postgres -v

# Download the debug symbols of the Debian package
pg_spinlock_delay_tracer -x /usr/lib/postgresql/17/bin/postgres --debuginfod-urls https://debuginfod.debian.net
"""

# With link time optimization, the beginning of perform_spin_delay (counting
# the spins) is inlined into the callers (e.g., s_lock), which are probed via
# the DWARF debug information
PROBES = [
    Probe(
        None,
        "perform_spin_delay",
        "spin_delay",
        source_file="s_lock.c",
        args=(("status", "void *"),),
    ),
]

parser = argparse.ArgumentParser(
    description="",
    formatter_class=argparse.RawDescriptionHelpFormatter,
    epilog=EXAMPLES,
)
parser.add_argument(
    "-V",
    "--version",
    action="version",
    version=f"{parser.prog} ({__version__})",
)
parser.add_argument("-v", "--verbose", action="store_true", help="Be verbose")
parser.add_argument(
    "-p",
    "--pid",
    type=int,
    nargs="+",
    dest="pids",
    metavar="PID",
    help="the pid(s) to trace",
)
parser.add_argument(
    "-x",
    "--exe",
    type=str,
    required=True,
    dest="path",
    metavar="PATH",
    help="path to binary",
)
parser.add_argument(
    "-d",
    "--dry-run",
    action="store_true",
    help="compile and load the BPF program but exit afterward",
)
BPFHelper.add_buffer_size_argument(parser)
debuginfod.add_argument(parser)


class PGSpinDelayTracer:
    def __init__(self, prog_args):
        self.bpf_instance = None
        self.lost_events = None
        self.args = prog_args
        self.probe_sites = ProbeSites(self.args.path, self.args.verbose)

        # Belong the processes to the binary?
        BPFHelper.check_pid_exe(self.args.pids, self.args.path)

    @staticmethod
    def _decode_field(value):
        return value.decode("utf-8", "replace").rstrip("\x00")

    def print_lock_event(self, _ctx, data, _size):
        """
        Print a new spin delay event.
        """
        event = self.bpf_instance["lockevents"].event(data)

        if self.args.pids and event.pid not in self.args.pids:
            return

        file_name = self._decode_field(event.file) or "(unknown)"
        func_name = self._decode_field(event.func) or "(unknown)"

        print(
            f"{event.timestamp} [Pid {event.pid}] SpinDelay "
            f"spins={event.spins} delays={event.delays} "
            f"cur_delay={event.cur_delay} at {func_name}, {file_name}:{event.line}"
        )

    def init(self):
        """
        Init the PostgreSQL spin delay tracer
        """
        site_probes = self.probe_sites.resolve(PROBES)
        bpf_program = BPFHelper.read_bpf_program("pg_spinlock_delay_tracer.c")
        bpf_program = bpf_program.replace("__SITE_PROBES__", site_probes)

        if self.args.verbose:
            print(bpf_program)

        # Disable warnings like
        # 'warning: '__HAVE_BUILTIN_BSWAP32__' macro redefined [-Wmacro-redefined]'
        bpf_cflags = ["-Wno-macro-redefined"] if not self.args.verbose else []

        print("===> Compiling BPF program")
        self.bpf_instance = BPFHelper.create_bpf_instance(
            bpf_program, bpf_cflags, self.args.buffer_size
        )

        print("===> Attaching BPF probes")
        self.attach_probes()

        # Open the event queue
        self.bpf_instance["lockevents"].open_ring_buffer(self.print_lock_event)
        self.lost_events = LostEventsReporter(self.bpf_instance, self.args.buffer_size)

    def attach_probes(self):
        """
        Attach BPF probes
        """
        self.probe_sites.attach(self.bpf_instance, PROBES)

    def run(self):
        """
        Run the BPF program and read results
        """
        print("===> Ready to trace")
        while True:
            try:
                self.bpf_instance.ring_buffer_poll(timeout=1000)
                self.lost_events.check()
            except KeyboardInterrupt:
                self.lost_events.summary()
                sys.exit(0)


def main():
    """
    Entry point for the BPF based PostgreSQL spin delay tracer.
    """
    args = parser.parse_args()
    debuginfod.set_urls(args.debuginfod_urls)

    pg_spin_delay_tracer = PGSpinDelayTracer(args)
    pg_spin_delay_tracer.init()

    if not args.dry_run:
        pg_spin_delay_tracer.run()


if __name__ == "__main__":
    main()
