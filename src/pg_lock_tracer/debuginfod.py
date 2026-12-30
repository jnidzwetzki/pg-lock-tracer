"""
Download debug information from debuginfod servers

Distributions run debuginfod servers (https://sourceware.org/elfutils/
Debuginfod.html), which provide the debug information of their packages by
build-id. This module calls the client library of elfutils (libdebuginfod),
which downloads the files into its cache (e.g., ~/.cache/debuginfod_client)
and is configured by environment variables (see debuginfod-find(1)).

The servers are only contacted if DEBUGINFOD_URLS is set.
"""

import ctypes
import functools
import os
import signal
import sys
from contextlib import contextmanager
from pathlib import Path

URLS_VARIABLE = "DEBUGINFOD_URLS"
LIBRARY = "libdebuginfod.so.1"


def add_argument(parser):
    """
    Add the --debuginfod-urls option to the argument parser of a tool
    """
    parser.add_argument(
        "--debuginfod-urls",
        type=str,
        metavar="URLS",
        help="download the debug information from these debuginfod servers "
        "(separated by spaces) if it is not installed (default: the environment "
        f"variable {URLS_VARIABLE}, which sudo usually does not pass on)",
    )


def set_urls(urls):
    """
    Use the servers of the --debuginfod-urls option (None if it is not given).
    The environment variable is read by libdebuginfod.
    """
    if urls is not None:
        os.environ[URLS_VARIABLE] = urls


def find_debug_file(build_id):
    """
    Return the path of the debug file with the given build-id (a hex string),
    or None if debuginfod is not enabled or does not provide the file
    """
    urls = os.environ.get(URLS_VARIABLE, "").strip()
    if not urls:
        return None

    return _download(build_id, urls)


@functools.cache
def _download(build_id, urls):
    """
    Get the debug file from the cache of libdebuginfod or from the servers.
    The library reads the URLs from the environment, here they are only part
    of the key of the Python cache (the debug information is opened several
    times, but the messages should be printed once).
    """
    library = _load_library()
    if library is None:
        return None

    _printerr(
        f"===> Searching the debug information {build_id} with debuginfod ({urls})"
    )

    client = library.debuginfod_begin()
    if not client:
        _printerr("===> Warning: unable to initialize the debuginfod client")
        return None

    path = ctypes.c_void_p()
    try:
        with _default_interrupt_handler():
            # A length of 0 means that the build-id is a hex string
            fd = library.debuginfod_find_debuginfo(
                client, build_id.encode(), 0, ctypes.byref(path)
            )
    finally:
        library.debuginfod_end(client)

    if fd < 0:
        _printerr(f"===> debuginfod did not provide the file: {os.strerror(-fd)}")
        return None

    os.close(fd)
    filename = os.fsdecode(ctypes.string_at(path))
    ctypes.CDLL(None).free(path)
    return Path(filename)


def _load_library():
    try:
        library = ctypes.CDLL(LIBRARY)
    except OSError:
        _printerr(
            f"===> Warning: debuginfod is enabled, but {LIBRARY} is not "
            "installed (e.g., the package libdebuginfod1t64 or libdebuginfod1)"
        )
        return None

    library.debuginfod_begin.argtypes = []
    library.debuginfod_begin.restype = ctypes.c_void_p
    library.debuginfod_find_debuginfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    library.debuginfod_find_debuginfo.restype = ctypes.c_int
    library.debuginfod_end.argtypes = [ctypes.c_void_p]
    library.debuginfod_end.restype = None
    return library


@contextmanager
def _default_interrupt_handler():
    """
    Python handles Ctrl-C after the call of a C function returns, i.e., after
    the download. Let Ctrl-C terminate the process immediately instead.
    """
    handler = signal.getsignal(signal.SIGINT)
    if handler is not signal.default_int_handler:
        # Ignored (e.g., a background process) or handled by the application
        yield
        return

    signal.signal(signal.SIGINT, signal.SIG_DFL)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, handler)


def _printerr(message):
    # The events can be written to stdout, so messages go to stderr
    print(message, file=sys.stderr)
