"""
Locate where inlined functions are called using DWARF debug information

Optimizing compilers often inline functions into their callers. If you set a
uprobe on the symbol of that function, it only triggers for calls to the
out-of-line copy, while the inlined copies are missed. In some cases,
functions are inlined completely and do not have a symbol at all. For
example, in a PostgreSQL build with -O2, GrantLock is inlined into five
different callers (including LockAcquireExtended, which is the usual way to
grant a lock), and FastPathGrantRelationLock only exists as an inlined
function inside LockAcquireExtended.

DWARF debug information (from a build with -g or from the -dbgsym package
of a distribution) lists all copies of a function, along with the
locations of the function parameters for each copy. This module uses this
information in three steps:

1. find_debug_info() locates the debug information in the binary itself,
   in the build-id based path (/usr/lib/debug/.build-id/xx/yyyy.debug), or
   in the file referenced by the .gnu_debuglink section. If it is not
   installed, it is downloaded with debuginfod (see debuginfod.py), provided
   that DEBUGINFOD_URLS is set.

2. DwarfSiteResolver.find_sites() returns the copies of a function (the
   DW_TAG_subprogram for the out-of-line copy and DW_TAG_inlined_subroutine
   entries for the inlined copies) along with the address of their first
   instruction. For each requested parameter, the location at this address
   is evaluated (see location_from_operations()):

     DW_OP_reg9                         value in a register (%r9)
     DW_OP_breg7 16                     value in memory at %rsp + 16
     DW_OP_breg3 -8; DW_OP_stack_value  value is %rbx - 8
     DW_OP_lit7; DW_OP_stack_value      constant value 7
     DW_OP_fbreg -80; DW_OP_stack_value value is the frame base - 80 (e.g.,
                                        a pointer to a local variable of the
                                        function that contains the copy)
     DW_OP_entry_value(DW_OP_reg4);     value of %rsi at the entry of the
       DW_OP_stack_value                function that contains the copy
     DW_OP_breg12 16; DW_OP_deref;      value in memory at *(%r12 + 16) + 8
       DW_OP_plus_uconst 8              (an expression of several operations)
     DW_AT_const_value 1                constant value 1 (instead of a
                                        location)

   The frame base of DW_OP_fbreg is usually the canonical frame address
   (CFA, DW_OP_call_frame_cfa), which is a register + offset (e.g., %rbp +
   16) at each address. It is read from the call frame information
   (.eh_frame) of the binary.

   Expressions of several operations (registers, constants, arithmetic,
   DW_OP_deref) are translated into a C expression, which reads memory with
   bpf_probe_read_user() (see expression_operations()). All other locations
   (e.g., DW_OP_piece or DW_OP_addr) and parameters that are optimized out
   are reported as unavailable.

3. render_sites() generates a BPF probe for each copy. The BPF program
   implements each probed function as a handler that receives the function
   parameters (e.g., handle_lock_grant(ctx, lock, lockmode)). The generated
   probe reads the parameters from their locations and calls the handler:

     int site_GrantLock_4f788f(struct pt_regs *ctx) {
       void *lock = (void *)ctx->di;
       int lockmode = (int)ctx->bx;
       handle_lock_grant(ctx, lock, lockmode);
       return 0;
     }

   Unavailable parameters are passed as 0 (or -1 for an int, which is
   printed as an unknown lock mode).

   A DW_OP_entry_value location refers to the value of a register when the
   containing function was entered, which is overwritten at the copy. For
   these, an additional probe at the entry of the containing function stores
   the register in a map (per thread) and the probe of the copy reads it:

     BPF_HASH(entry_value_4f7070_si, u64, u64);

     int entry_value_4f7070_si_save(struct pt_regs *ctx) {
       u64 pid_tgid = bpf_get_current_pid_tgid();
       u64 value = ctx->si;
       entry_value_4f7070_si.update(&pid_tgid, &value);
       return 0;
     }

     int site_FastPathGrantRelationLock_4f7c29(struct pt_regs *ctx) {
       u64 pid_tgid = bpf_get_current_pid_tgid();
       u32 relid = (u32)ctx->si;
       u64 *lockmode_entry = entry_value_4f7070_si.lookup(&pid_tgid);
       int lockmode = lockmode_entry ? (int)*lockmode_entry : (int)-1;
       handle_lock_fastpath_grant(ctx, relid, lockmode);
       return 0;
     }

   The generated code replaces the __SITE_PROBES__ placeholder of the BPF
   program, and the probes are attached to the addresses of the copies.

The packages of the Linux distributions need two extensions:

* Link time optimization (LTO): the code of a function is not part of the
  compile unit of its source file (which contains only the declaration) but
  of the '<artificial>' compile units created by the linker. These units are
  searched as well, but only the ones whose line program lists the source
  file, since reading all DIEs of all units is slow.

* dwz: the -dbgsym packages of Debian and Ubuntu move parts of the debug
  information (e.g., the function names) into a supplementary file, which
  is referenced by the .gnu_debugaltlink section and loaded as well.

x86_64 and arm64 (aarch64) are supported. The architecture is taken from
the ELF header of the binary (see Architecture). The examples above are
x86_64; on arm64, the registers are x0 ... x30 and sp, which are read from
ctx->regs[0] ... ctx->regs[30] and ctx->sp.
"""

import bisect
import os
import re
from dataclasses import dataclass
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.dwarf.callframe import FDE
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.dwarf.locationlists import (
    BaseAddressEntry,
    LocationExpr,
    LocationParser,
)
from elftools.dwarf.ranges import BaseAddressEntry as RangeBaseAddressEntry
from elftools.elf.elffile import ELFFile

# A relative import, so that the copies of this module are identical
from .debuginfod import find_debug_file


@dataclass(frozen=True)
class Architecture:
    """
    The registers of a CPU architecture. registers maps the DWARF register
    numbers to the pt_regs members used in the generated BPF code (read as
    ctx->member), and display_names to their names in assembly.
    """

    name: str
    registers: tuple[str, ...]
    display_names: tuple[str, ...]

    def register(self, number):
        """
        The pt_regs member of a DWARF register number, or None for a
        register that is not supported (e.g., a SSE or SIMD register)
        """
        if number is None or not 0 <= number < len(self.registers):
            return None
        return self.registers[number]

    def display(self, member):
        """
        The name of a pt_regs member in assembly (e.g., 'si' -> '%rsi')
        """
        if member in self.registers:
            return self.display_names[self.registers.index(member)]
        return member


# The DWARF register numbers of the System V AMD64 ABI
X86_64 = Architecture(
    "x86_64",
    registers=(
        "ax",
        "dx",
        "cx",
        "bx",
        "si",
        "di",
        "bp",
        "sp",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r14",
        "r15",
    ),
    display_names=(
        "%rax",
        "%rdx",
        "%rcx",
        "%rbx",
        "%rsi",
        "%rdi",
        "%rbp",
        "%rsp",
        "%r8",
        "%r9",
        "%r10",
        "%r11",
        "%r12",
        "%r13",
        "%r14",
        "%r15",
    ),
)

# The DWARF register numbers of the AArch64 ABI (x0 ... x30, sp)
AARCH64 = Architecture(
    "aarch64",
    registers=(*(f"regs[{number}]" for number in range(31)), "sp"),
    display_names=(*(f"x{number}" for number in range(31)), "sp"),
)

# The architectures by the e_machine field of the ELF header
ARCHITECTURES = {"EM_X86_64": X86_64, "EM_AARCH64": AARCH64}


def architecture_of(elf):
    """
    The architecture of an ELF file, or None if it is not supported
    """
    return ARCHITECTURES.get(elf["e_machine"])


# The value used for a parameter that is not available at a call site
UNAVAILABLE_VALUES = {"int": "-1"}
UNAVAILABLE_DEFAULT = "0"

DEBUG_DIR = Path("/usr/lib/debug")


@dataclass(frozen=True)
class ArgLocation:
    """
    The location of a function parameter at a call site

    kind is one of:
      register    - the value is stored in register
      memory      - the value is stored in memory at register + offset
      address     - the value is register + offset
      constant    - the value is the constant value
      entry_value - the value is the content of register at the entry of
                    the function at entry_address that contains the call site
      expression  - the value is computed by the operations (a simplified
                    DWARF expression, see expression_operations())
      expression_memory - the value is stored in memory at the address that
                    is computed by the operations
      unavailable - the value is optimized out
    """

    kind: str
    register: str | None = None
    offset: int = 0
    value: int = 0
    entry_address: int = 0
    operations: tuple = ()

    def describe(self, caller=None, arch=X86_64):
        """
        A human readable description of the location (e.g., '%rsi')
        """
        register = arch.display(self.register) if self.register else ""

        if self.kind == "register":
            return register
        if self.kind == "memory":
            return f"memory at {register}{self.offset:+d}"
        if self.kind == "address":
            return f"{register}{self.offset:+d}"
        if self.kind == "constant":
            return f"constant {self.value}"
        if self.kind == "entry_value":
            return f"{register} at the entry of {caller or hex(self.entry_address)}"
        if self.kind == "expression":
            return expression_description(self.operations, arch)
        if self.kind == "expression_memory":
            return f"memory at {expression_description(self.operations, arch)}"
        return "optimized out"


@dataclass(frozen=True)
class Site:
    """
    A call site of a function. kind is 'out_of_line' for the concrete copy
    of the function and 'inlined' for an inlined copy. caller is the name of
    the (concrete) function an inlined copy is inlined into, and via lists
    the inlined functions in between (innermost first). arch is the
    architecture of the binary, whose registers the locations refer to.
    """

    function: str
    address: int
    kind: str
    args: tuple[tuple[str, str, ArgLocation], ...]
    caller: str | None = None
    via: tuple[str, ...] = ()
    arch: Architecture = X86_64

    @property
    def unavailable_args(self):
        return [name for name, _, loc in self.args if loc.kind == "unavailable"]


def find_debug_info(binary):
    """
    Return the ELF file that contains the DWARF debug information of the
    binary, or None if no debug information can be found.

    The debug information is searched in the binary itself, in the build-id
    based path (e.g., installed by the -dbgsym packages), in the file
    referenced by the .gnu_debuglink section, and on the debuginfod servers
    (if DEBUGINFOD_URLS is set). Binaries of an architecture that is not
    supported (see ARCHITECTURES) have no usable debug information.
    """
    elf = _open_elf(binary)

    if architecture_of(elf) is None:
        return None

    if _usable_debug_info(elf):
        return elf

    for candidate in _debug_file_candidates(binary, elf):
        if candidate.is_file():
            debug_elf = _open_elf(candidate)
            if _usable_debug_info(debug_elf):
                return debug_elf

    for build_id in _build_ids(elf):
        debug_elf = _download_debug_info(build_id)
        if debug_elf and _usable_debug_info(debug_elf):
            return debug_elf

    return None


def _download_debug_info(build_id):
    """
    Download the debug file with debuginfod. A response that is not the
    requested file (e.g., the login page of a proxy) is ignored.
    """
    path = find_debug_file(build_id)
    if path is None:
        return None

    try:
        elf = _open_elf(path)
    except ELFError:
        return None

    return elf if build_id in _build_ids(elf) else None


def _open_elf(path):
    """
    Open an ELF file. The stream loader opens the supplementary debug file
    referenced by the .gnu_debugaltlink section of debug information that is
    compressed with dwz (e.g., the -dbgsym packages of Debian and Ubuntu).
    These files contain parts of the debug information, such as the names
    of the functions.
    """

    def load(name):
        _, build_id = _altlink(elf)
        return open(_supplementary_file(path, name, build_id), "rb")

    elf = ELFFile(open(path, "rb"), load)  # noqa: SIM115
    return elf


def _altlink(elf):
    """
    The name and the build-id (a hex string) of the supplementary debug file
    referenced by the ELF file, or (None, None)
    """
    section = elf.get_section_by_name(".gnu_debugaltlink")
    if section is None:
        return None, None

    name, _, build_id = section.data().partition(b"\x00")
    return os.fsdecode(name), build_id.hex()


def _supplementary_file(path, name, build_id):
    """
    The path of the supplementary debug file with the given name and
    build-id, which is referenced by the debug file at path, or None if it
    does not exist and is not provided by debuginfod
    """
    name = Path(name)

    if not name.is_absolute():
        candidates = [Path(path).parent / name]
    else:
        candidates = [name]
        # Debug files installed below another directory than /usr/lib/debug
        if name.is_relative_to("/usr/lib/debug"):
            candidates.append(DEBUG_DIR / name.relative_to("/usr/lib/debug"))

    installed = next((c for c in candidates if c.is_file()), None)
    if installed or not build_id:
        return installed

    elf = _download_debug_info(build_id)
    return Path(elf.stream.name) if elf else None


def _usable_debug_info(elf):
    """
    Does the ELF file contain debug information, and is the supplementary
    debug file it references (if any) available?
    """
    if not elf.get_section_by_name(".debug_info"):
        return False

    name, build_id = _altlink(elf)
    if name is None:
        return True

    return _supplementary_file(elf.stream.name, name, build_id) is not None


def _build_ids(elf):
    """
    The build-id of the ELF file (as a list of hex strings, usually one)
    """
    section = elf.get_section_by_name(".note.gnu.build-id")
    if section is None:
        return []

    return [
        note["n_desc"]
        for note in section.iter_notes()
        if note["n_type"] == "NT_GNU_BUILD_ID"
    ]


def _debug_file_candidates(binary, elf):
    """
    Possible locations of the separate debug file of the binary
    """
    for build_id in _build_ids(elf):
        yield DEBUG_DIR / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"

    debuglink = elf.get_section_by_name(".gnu_debuglink")
    if debuglink:
        name = debuglink.data().split(b"\x00", 1)[0].decode()
        binary_dir = Path(os.path.realpath(binary)).parent
        yield binary_dir / name
        yield binary_dir / ".debug" / name
        yield DEBUG_DIR / binary_dir.relative_to("/") / name


class DwarfSiteResolver:
    """
    Resolve the call sites of functions in the DWARF debug information
    """

    def __init__(self, elf, binary=None):
        """
        elf is the ELF file with the debug information, binary the path of
        the binary (if the debug information is a separate file), which
        contains the call frame information.
        """
        self.arch = architecture_of(elf)
        if self.arch is None:
            raise ValueError(f"Unsupported architecture {elf['e_machine']}")

        self.dwarf = elf.get_dwarf_info()
        self.binary = binary
        self.location_parser = LocationParser(self.dwarf.location_lists())
        self.expr_parser = DWARFExprParser(self.dwarf.structs)

        # Map: source file name -> list of compile units
        self._cus_by_source = None

        # The compile units created by link time optimization
        self._lto_cus = None

        # Map: compile unit offset -> names of the files of its line program
        self._files_by_cu = {}

        # Map: compile unit offset -> {function name -> DIEs}
        self._functions_by_cu = {}

        # The FDEs of the call frame information as sorted lists of their
        # start addresses and of (start, end, FDE), read on first use
        self._fde_starts = None
        self._fdes = None

    def find_sites(self, function, source_file, args):
        """
        Return the call sites of the function, which is defined in the given
        source file. args is a list of (parameter name, C type) of the
        parameters whose locations should be resolved.
        """
        sites = []
        addresses = set()
        source_cus = self._compile_units(source_file)
        source_offsets = {cu.cu_offset for cu in source_cus}

        for cu in source_cus + self._lto_compile_units(source_file, source_cus):
            for die in self._function_dies(cu).get(function, []):
                # In LTO units, ignore functions of other source files that
                # have the same name (e.g., static functions). Declarations
                # in the supplementary debug file (dwz) cannot be checked.
                if cu.cu_offset not in source_offsets:
                    origin = _root_origin(die)
                    if (
                        origin.dwarfinfo is self.dwarf
                        and origin.cu.cu_offset not in source_offsets
                    ):
                        continue

                # Address 0 is code removed by the linker (e.g., with LTO),
                # and copies can be listed more than once
                address = self._site_address(cu, die)
                if not address or address in addresses:
                    continue
                addresses.add(address)

                kind = "inlined" if die.tag == "DW_TAG_inlined_subroutine" else ""
                kind = kind or "out_of_line"

                params = {
                    _die_name(child): child
                    for child in die.iter_children()
                    if child.tag == "DW_TAG_formal_parameter"
                }

                site_args = tuple(
                    (
                        name,
                        ctype,
                        self._arg_location(cu, die, params.get(name), address),
                    )
                    for name, ctype in args
                )

                caller, via = None, ()
                if kind == "inlined":
                    caller = _die_name(_containing_function(die))
                    via = _inlined_callers(die)

                sites.append(
                    Site(function, address, kind, site_args, caller, via, self.arch)
                )

        return sorted(sites, key=lambda site: site.address)

    def _compile_units(self, source_file):
        """
        The compile units of the source file (all units if the source file
        is not found, e.g., due to link time optimization)
        """
        if self._cus_by_source is None:
            self._cus_by_source = {}
            self._lto_cus = []
            for cu in self.dwarf.iter_CUs():
                name = _die_name(cu.get_top_DIE()) or ""
                if name == "<artificial>":
                    self._lto_cus.append(cu)
                else:
                    self._cus_by_source.setdefault(os.path.basename(name), []).append(
                        cu
                    )

        if source_file in self._cus_by_source:
            return self._cus_by_source[source_file]

        return [cu for cus in self._cus_by_source.values() for cu in cus]

    def _lto_compile_units(self, source_file, source_cus):
        """
        The compile units created by link time optimization (named
        '<artificial>') that might contain copies of functions of the source
        file. With LTO, the code of a function is not part of the compile unit
        of its source file, which only contains the declaration. Units that
        contain code of the source file list it in the files of their line
        program, which is much faster to check than reading all DIEs.
        """
        self._compile_units(source_file)

        # Source file not found, all units are already searched
        if source_file not in self._cus_by_source:
            return []

        return [
            cu for cu in self._lto_cus if source_file in self._line_program_files(cu)
        ]

    def _line_program_files(self, cu):
        """
        The names of the files of the line program of the compile unit
        """
        if cu.cu_offset not in self._files_by_cu:
            files = set()
            line_program = self.dwarf.line_program_for_CU(cu)
            if line_program is not None:
                for entry in line_program.header.file_entry:
                    name = entry.name
                    if isinstance(name, bytes):
                        files.add(os.path.basename(name.decode()))
            self._files_by_cu[cu.cu_offset] = files

        return self._files_by_cu[cu.cu_offset]

    def _function_dies(self, cu):
        """
        The concrete and inlined copies of all functions of the compile unit
        """
        if cu.cu_offset not in self._functions_by_cu:
            functions = {}
            for die in cu.iter_DIEs():
                if die.tag in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
                    name = _die_name(die)
                    if name:
                        functions.setdefault(name, []).append(die)
            self._functions_by_cu[cu.cu_offset] = functions

        return self._functions_by_cu[cu.cu_offset]

    def _site_address(self, cu, die):
        """
        The address of the first instruction of the function copy
        """
        low_pc = self._address_attribute(cu, die, "DW_AT_low_pc")

        if "DW_AT_entry_pc" in die.attributes:
            attribute = die.attributes["DW_AT_entry_pc"]
            # DWARF 5: a constant entry_pc is an offset to the low_pc
            if attribute.form.startswith("DW_FORM_data") and low_pc is not None:
                return low_pc + attribute.value
            return self._address_attribute(cu, die, "DW_AT_entry_pc")

        if low_pc is not None:
            return low_pc

        if "DW_AT_ranges" in die.attributes:
            ranges = self.dwarf.range_lists().get_range_list_at_offset(
                die.attributes["DW_AT_ranges"].value, cu=cu
            )
            base = self._cu_base_address(cu)
            for entry in ranges:
                # The range list can set its own base address, e.g., in the
                # compile units created by LTO, whose base address is 0
                if isinstance(entry, RangeBaseAddressEntry):
                    base = entry.base_address
                    continue

                if hasattr(entry, "begin_offset"):
                    if getattr(entry, "is_absolute", False):
                        return entry.begin_offset
                    return base + entry.begin_offset

        return None

    def _address_attribute(self, cu, die, name):
        """
        The value of an address attribute (e.g., DW_AT_low_pc)
        """
        attribute = die.attributes.get(name)
        if attribute is None:
            return None

        if attribute.form in ("DW_FORM_addrx", "DW_FORM_GNU_addr_index") or (
            attribute.form.startswith("DW_FORM_addrx")
        ):
            return self.dwarf.get_addr(cu, attribute.value)

        return attribute.value

    def _cu_base_address(self, cu):
        return self._address_attribute(cu, cu.get_top_DIE(), "DW_AT_low_pc") or 0

    def _arg_location(self, cu, site_die, param_die, address):
        """
        The location of the parameter at the address
        """
        if param_die is None:
            return ArgLocation("unavailable")

        # A parameter with a constant value (at all addresses of the copy)
        if "DW_AT_location" not in param_die.attributes:
            if "DW_AT_const_value" in param_die.attributes:
                return constant_location(param_die.attributes["DW_AT_const_value"])
            return ArgLocation("unavailable")

        location = self.location_parser.parse_from_attribute(
            param_die.attributes["DW_AT_location"],
            cu.header.version,
            die=param_die,
        )

        if isinstance(location, LocationExpr):
            expression = location.loc_expr
        else:
            expression = self._location_list_expression(cu, location, address)

        if expression is None:
            return ArgLocation("unavailable")

        operations = _operations(self.expr_parser.parse_expr(expression))
        return location_from_operations(
            operations,
            lambda: _function_entry(self, cu, site_die),
            lambda: self._frame_base(site_die, address),
            self.arch,
        )

    def _frame_base(self, die, address):
        """
        The frame base of the concrete function that contains the DIE at
        the address as (register, offset), or None if it is unknown
        """
        function = _containing_function(die)
        if function is None or "DW_AT_frame_base" not in function.attributes:
            return None

        attribute = function.attributes["DW_AT_frame_base"]
        if attribute.form != "DW_FORM_exprloc":
            return None

        operations = _operations(self.expr_parser.parse_expr(attribute.value))
        if len(operations) != 1:
            return None

        name, args = operations[0]
        if name == "DW_OP_call_frame_cfa":
            return self.canonical_frame_address(address)

        register = _register_name(name, args, "DW_OP_breg", self.arch)
        if register:
            return register, args[-1]

        return None

    def canonical_frame_address(self, address):
        """
        The canonical frame address (CFA) at the address as (register,
        offset), from the call frame information of the binary
        """
        if self._fdes is None:
            self._read_call_frame_information()

        index = bisect.bisect_right(self._fde_starts, address) - 1
        if index < 0:
            return None

        start, end, fde = self._fdes[index]
        if not start <= address < end:
            return None

        rule = None
        for row in fde.get_decoded().table:
            if row["pc"] > address:
                break
            rule = row.get("cfa")

        if rule is None or rule.expr is not None or rule.reg is None:
            return None
        register = self.arch.register(rule.reg)
        if register is None:
            return None

        return register, rule.offset

    def _read_call_frame_information(self):
        """
        Read the FDEs of the call frame information. The separate debug
        file contains no .eh_frame data, it is read from the binary. This
        takes a few seconds for a PostgreSQL binary, so it is only done if a
        location refers to the frame base.
        """
        dwarf = self.dwarf
        if self.binary is not None:
            dwarf = ELFFile(open(self.binary, "rb")).get_dwarf_info()  # noqa: SIM115

        entries = []
        if dwarf.has_EH_CFI():
            entries = dwarf.EH_CFI_entries()
        elif dwarf.has_CFI():
            entries = dwarf.CFI_entries()

        self._fdes = sorted(
            (
                (
                    entry["initial_location"],
                    entry["initial_location"] + entry["address_range"],
                    entry,
                )
                for entry in entries
                if isinstance(entry, FDE)
            ),
            key=lambda fde: fde[0],
        )
        self._fde_starts = [fde[0] for fde in self._fdes]

    def _location_list_expression(self, cu, location_list, address):
        """
        The expression of the location list entry that covers the address
        """
        base = self._cu_base_address(cu)

        for entry in location_list:
            if isinstance(entry, BaseAddressEntry):
                base = entry.base_address
                continue

            if not hasattr(entry, "begin_offset"):
                continue

            begin, end = entry.begin_offset, entry.end_offset
            if not entry.is_absolute:
                begin, end = base + begin, base + end

            if begin <= address < end:
                return entry.loc_expr

        return None


def constant_location(attribute):
    """
    The location of a parameter with a DW_AT_const_value attribute: an
    integer constant (DW_FORM_data*, DW_FORM_sdata, DW_FORM_udata) or the
    bytes of the value (DW_FORM_block*), e.g., for a parameter that is a
    compile-time constant at an inlined copy
    """
    value = attribute.value
    if isinstance(value, int):
        return ArgLocation("constant", value=value)

    if isinstance(value, (list, bytes)) and 0 < len(value) <= 8:
        return ArgLocation(
            "constant", value=int.from_bytes(bytes(value), "little", signed=True)
        )

    return ArgLocation("unavailable")


def _containing_function(die):
    """
    The DIE of the concrete function that contains the DIE
    """
    parent = die.get_parent()
    while parent is not None:
        if parent.tag == "DW_TAG_subprogram":
            return parent
        parent = parent.get_parent()
    return None


def _root_origin(die):
    """
    The DIE at the end of the abstract origin chain of a function copy (the
    declaration of the function)
    """
    seen = set()
    while (id(die.dwarfinfo), die.offset) not in seen:
        seen.add((id(die.dwarfinfo), die.offset))
        for attribute in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if attribute in die.attributes:
                die = die.get_DIE_from_attribute(attribute)
                break
        else:
            break
    return die


def _inlined_callers(die):
    """
    The names of the inlined functions between the DIE and its concrete
    function (innermost first)
    """
    names = []
    parent = die.get_parent()
    while parent is not None and parent.tag != "DW_TAG_subprogram":
        if parent.tag == "DW_TAG_inlined_subroutine":
            names.append(_die_name(parent))
        parent = parent.get_parent()
    return tuple(names)


def _function_entry(resolver, cu, die):
    """
    The entry address of the concrete function that contains the DIE
    """
    function = _containing_function(die)
    if function is None:
        return None

    # Functions split into hot and cold parts have ranges and no low_pc
    return resolver._site_address(cu, function)


def _operations(parsed_ops):
    """
    Convert parsed DWARF expression operations into a list of
    (operation name, arguments), including the sub-expression of
    DW_OP_entry_value
    """
    operations = []
    for op in parsed_ops:
        args = op.args
        if op.op_name in ("DW_OP_entry_value", "DW_OP_GNU_entry_value"):
            args = [_operations(args[0])]
        operations.append((op.op_name, args))
    return operations


CONSTANT_OPERATIONS = {
    "DW_OP_const1u",
    "DW_OP_const1s",
    "DW_OP_const2u",
    "DW_OP_const2s",
    "DW_OP_const4u",
    "DW_OP_const4s",
    "DW_OP_const8u",
    "DW_OP_const8s",
    "DW_OP_constu",
    "DW_OP_consts",
}


def location_from_operations(operations, function_entry, frame_base=None, arch=X86_64):
    """
    Translate a DWARF location expression, given as a list of
    (operation name, arguments), into an ArgLocation. function_entry is a
    callable returning the entry address of the function that contains the
    call site (needed for DW_OP_entry_value), frame_base a callable
    returning the frame base at the call site as (register, offset) or None
    (needed for DW_OP_fbreg). arch is the architecture whose DWARF register
    numbers the operations use.
    """
    ops = list(operations)

    # DW_OP_stack_value: the expression computes the value (not its address)
    stack_value = bool(ops) and ops[-1][0] == "DW_OP_stack_value"
    if stack_value:
        ops = ops[:-1]

    if len(ops) == 1:
        location = _single_operation_location(
            *ops[0], stack_value, function_entry, frame_base, arch
        )
        if location is not None:
            return location

    # Expressions of several operations (e.g., a value read via a pointer)
    expression = expression_operations(ops, frame_base, arch)
    if expression is not None:
        kind = "expression" if stack_value else "expression_memory"
        return ArgLocation(kind, operations=expression)

    return ArgLocation("unavailable")


def _single_operation_location(
    name, args, stack_value, function_entry, frame_base, arch
):
    """
    The location of an expression that consists of one operation (and an
    optional DW_OP_stack_value), or None if it is not supported
    """
    # Register: DW_OP_reg0 ... DW_OP_reg31, DW_OP_regx
    register = _register_name(name, args, "DW_OP_reg", arch)
    if register and not stack_value:
        return ArgLocation("register", register=register)

    # Register + offset: DW_OP_breg0 ... DW_OP_breg31, DW_OP_bregx
    register = _register_name(name, args, "DW_OP_breg", arch)
    if register:
        kind = "address" if stack_value else "memory"
        return ArgLocation(kind, register=register, offset=args[-1])

    # Frame base + offset (e.g., a local variable of the containing function)
    if name == "DW_OP_fbreg" and frame_base is not None:
        base = frame_base()
        if base is not None:
            register, offset = base
            kind = "address" if stack_value else "memory"
            return ArgLocation(kind, register=register, offset=offset + args[0])

    # Constants
    if stack_value and name.startswith("DW_OP_lit") and name[9:].isdigit():
        return ArgLocation("constant", value=int(name[9:]))

    if stack_value and name in CONSTANT_OPERATIONS:
        return ArgLocation("constant", value=args[0])

    if name == "DW_OP_implicit_value":
        value = int.from_bytes(bytes(args[0]), "little", signed=True)
        return ArgLocation("constant", value=value)

    # The value of a register at the entry of the containing function
    if stack_value and name in ("DW_OP_entry_value", "DW_OP_GNU_entry_value"):
        inner = args[0]
        if len(inner) == 1:
            register = _register_name(*inner[0], "DW_OP_reg", arch)
            entry_address = function_entry()
            if register and entry_address is not None:
                return ArgLocation(
                    "entry_value", register=register, entry_address=entry_address
                )

    return None


# Binary operations of DWARF expressions and their C operators. All values
# are unsigned 64 bit integers, DW_OP_shra is an arithmetic shift.
BINARY_OPERATIONS = {
    "DW_OP_plus": "+",
    "DW_OP_minus": "-",
    "DW_OP_mul": "*",
    "DW_OP_and": "&",
    "DW_OP_or": "|",
    "DW_OP_xor": "^",
    "DW_OP_shl": "<<",
    "DW_OP_shr": ">>",
    "DW_OP_shra": ">>",
}

UNARY_OPERATIONS = {"DW_OP_neg": "-", "DW_OP_not": "~"}

# Operations that only rearrange the stack, as (values popped, indices of
# the popped values pushed again, bottom first)
STACK_OPERATIONS = {
    "DW_OP_dup": (1, (0, 0)),
    "DW_OP_drop": (1, ()),
    "DW_OP_swap": (2, (1, 0)),
    "DW_OP_over": (2, (0, 1, 0)),
}


def expression_operations(ops, frame_base, arch):
    """
    Translate the operations of a DWARF expression (without a trailing
    DW_OP_stack_value) that computes a value from registers, constants, and
    memory into a tuple of simplified operations:

      ("register", member, offset)  push the register + offset
      ("constant", value)           push the constant
      ("binary", name)              pop b and a, push a <op> b
      ("unary", name)               pop a, push <op> a
      ("deref", size)               pop an address, push the size bytes
                                    stored there
      ("stack", name)               rearrange the stack (DW_OP_dup, ...)

    Returns None if an operation is not supported (e.g., DW_OP_piece, or a
    SIMD register) or the expression is not valid.
    """
    expression = []

    for name, args in ops:
        simplified = _simplify_operation(name, args, frame_base, arch)
        if simplified is None:
            return None
        expression += simplified

    expression = tuple(expression)

    # Check the stack depth, an expression has a value on top of the stack
    def stub(*_args):
        return ""

    if not expression or _evaluate(expression, stub, stub, stub) is None:
        return None

    return expression


def _simplify_operation(name, args, frame_base, arch):
    """
    The simplified operations of a DWARF operation (see
    expression_operations()), or None if it is not supported
    """
    if name.startswith("DW_OP_breg") or name == "DW_OP_fbreg":
        base = _base_register(name, args, frame_base, arch)
        return None if base is None else [("register", *base)]
    if name.startswith("DW_OP_lit") and name[9:].isdigit():
        return [("constant", int(name[9:]))]
    if name in CONSTANT_OPERATIONS:
        return [("constant", args[0])]
    if name == "DW_OP_plus_uconst":
        return [("constant", args[0]), ("binary", "DW_OP_plus")]
    if name == "DW_OP_deref":
        return [("deref", 8)]
    if name == "DW_OP_deref_size":
        return [("deref", args[0])] if args[0] in (1, 2, 4, 8) else None

    for kind, names in (
        ("binary", BINARY_OPERATIONS),
        ("unary", UNARY_OPERATIONS),
        ("stack", STACK_OPERATIONS),
    ):
        if name in names:
            return [(kind, name)]

    return None


def _base_register(name, args, frame_base, arch):
    """
    The (register, offset) of a DW_OP_bregN/DW_OP_bregx or DW_OP_fbreg
    operation, or None if the register or the frame base is unknown
    """
    if name == "DW_OP_fbreg":
        base = frame_base() if frame_base is not None else None
        return None if base is None else (base[0], base[1] + args[0])

    register = _register_name(name, args, "DW_OP_breg", arch)
    return None if register is None else (register, args[-1])


def _evaluate(expression, register, deref, constant, signed_shift=None):
    """
    Evaluate a simplified expression (see expression_operations()) on a
    stack of strings, which is used to generate the C code and the
    description of the expression. register(member, offset), deref(size,
    address), and constant(value) return the strings of these operations,
    signed_shift(a, b) the string of an arithmetic shift. Returns the string
    on top of the stack, or None if the stack underflows.
    """
    stack = []

    for kind, *args in expression:
        # The number of values the operation pops
        popped = {"deref": 1, "unary": 1, "binary": 2}.get(kind, 0)
        if kind == "stack":
            popped = STACK_OPERATIONS[args[0]][0]
        if len(stack) < popped:
            return None

        if kind == "register":
            stack.append(register(*args))
        elif kind == "constant":
            stack.append(constant(args[0]))
        elif kind == "deref":
            stack.append(deref(args[0], stack.pop()))
        elif kind == "unary":
            stack.append(f"({UNARY_OPERATIONS[args[0]]}{stack.pop()})")
        elif kind == "binary":
            b, a = stack.pop(), stack.pop()
            if args[0] == "DW_OP_shra" and signed_shift is not None:
                stack.append(signed_shift(a, b))
            else:
                stack.append(f"({a} {BINARY_OPERATIONS[args[0]]} {b})")
        else:
            values = stack[len(stack) - popped :]
            del stack[len(stack) - popped :]
            stack.extend(values[index] for index in STACK_OPERATIONS[args[0]][1])

    return stack[-1] if stack else None


def expression_c_code(expression):
    """
    The C expression (an u64 value) of a simplified DWARF expression. Memory
    is read with the dwarf_deref_N() functions (see DEREF_FUNCTIONS).
    """

    def register(member, offset):
        if offset:
            return f"((u64)ctx->{member} + {_c_constant(offset)})"
        return f"(u64)ctx->{member}"

    return _evaluate(
        expression,
        register,
        lambda size, address: f"dwarf_deref_{size}({address})",
        _c_constant,
        lambda a, b: f"(u64)((s64){a} >> {b})",
    )


def expression_description(expression, arch):
    """
    A human readable description of a simplified DWARF expression, e.g.,
    '*(%r12+16) + 8'
    """

    def register(member, offset):
        name = arch.display(member)
        return f"{name}{offset:+d}" if offset else name

    def deref(size, address):
        address = address[1:-1] if address.startswith("(") else address
        return f"*({address})" if size == 8 else f"*u{size * 8}({address})"

    description = _evaluate(expression, register, deref, str)
    return description[1:-1] if description.startswith("(") else description


def _c_constant(value):
    """
    A constant as an u64 C literal
    """
    return f"{value}ULL" if value >= 0 else f"(u64)({value}LL)"


# Read memory for DWARF expressions (zero on failure)
DEREF_FUNCTIONS = "".join(
    f"static __always_inline u64 dwarf_deref_{size}(u64 address) {{\n"
    f"  u{size * 8} value = 0;\n"
    "  bpf_probe_read_user(&value, sizeof(value), (void *)address);\n"
    "  return value;\n"
    "}\n\n"
    for size in (1, 2, 4, 8)
)


def _register_name(name, args, prefix, arch):
    """
    The pt_regs field of the register of a DW_OP_regN/DW_OP_regx (or
    bregN/bregx) operation, or None if the operation is something else or
    refers to an unsupported register (e.g., a SSE register)
    """
    number = None
    suffix = name[len(prefix) :]

    if name == f"{prefix}x":
        number = args[0]
    elif name.startswith(prefix) and suffix.isdigit():
        number = int(suffix)

    return arch.register(number)


def _die_name(die):
    """
    The name of the DIE (following abstract origins of inlined and
    concrete copies)
    """
    seen = set()
    # The DIE might be in the supplementary debug file (dwz)
    while die is not None and (id(die.dwarfinfo), die.offset) not in seen:
        seen.add((id(die.dwarfinfo), die.offset))
        if "DW_AT_name" in die.attributes:
            name = die.attributes["DW_AT_name"].value
            # An unresolved reference into a missing supplementary file
            return name.decode() if isinstance(name, bytes) else None
        for attribute in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if attribute in die.attributes:
                die = die.get_DIE_from_attribute(attribute)
                break
        else:
            return None
    return None


def render_sites(sites):
    """
    Generate the BPF code for the call sites, given as a list of
    (site, handler). Each site is probed by a generated function that reads
    the parameters and calls the handler. Sites that read their parameters
    from the same locations share one function, which reduces the number of
    BPF programs (and open file descriptors) for functions with many copies.

    Returns the BPF code and a list of (BPF function name, address) of the
    probes to attach.
    """
    code = []
    probes = []
    entry_value_maps = {}

    # Map: function body -> name of the generated function
    functions = {}

    for site, handler in sites:
        prologue = []
        call_args = []

        for name, ctype, location in site.args:
            declaration = _declaration(ctype, name)
            if location.kind == "entry_value":
                key = (location.entry_address, location.register)
                if key not in entry_value_maps:
                    map_name = f"entry_value_{key[0]:x}_{_identifier(key[1])}"
                    entry_value_maps[key] = map_name
                    code.append(_render_entry_value_probe(map_name, location.register))
                    probes.append((f"{map_name}_save", location.entry_address))
                map_name = entry_value_maps[key]
                default = UNAVAILABLE_VALUES.get(ctype, UNAVAILABLE_DEFAULT)
                prologue.append(
                    f"  u64 *{name}_entry = {map_name}.lookup(&pid_tgid);\n"
                    f"  {declaration} = {name}_entry ? "
                    f"({ctype})*{name}_entry : ({ctype}){default};\n"
                )
            elif location.kind in ("memory", "expression_memory"):
                if location.kind == "memory":
                    address = f"ctx->{location.register} + {location.offset}"
                else:
                    address = expression_c_code(location.operations)
                prologue.append(
                    f"  {declaration} = 0;\n"
                    f"  bpf_probe_read_user(&{name}, sizeof({name}), "
                    f"(void *)({address}));\n"
                )
            else:
                prologue.append(f"  {declaration} = {_value(ctype, location)};\n")

            call_args.append(name)

        if any(loc.kind == "entry_value" for _, _, loc in site.args):
            prologue.insert(0, "  u64 pid_tgid = bpf_get_current_pid_tgid();\n")

        arguments = "".join(f", {arg}" for arg in call_args)
        body = "".join(prologue) + f"  {handler}(ctx{arguments});\n  return 0;\n"

        if body not in functions:
            functions[body] = f"site_{site.function}_{site.address:x}"
            code.append(f"int {functions[body]}(struct pt_regs *ctx) {{\n{body}}}\n")

        probes.append((functions[body], site.address))

    # The functions to read memory in DWARF expressions
    if any(
        operation[0] == "deref"
        for site, _ in sites
        for _, _, location in site.args
        for operation in location.operations
    ):
        code.insert(0, DEREF_FUNCTIONS)

    return "\n".join(code), probes


def _identifier(member):
    """
    A pt_regs member as part of a C identifier (e.g., 'regs[19]' -> 'regs_19')
    """
    return re.sub(r"\W+", "_", member).strip("_")


def _declaration(ctype, name):
    """
    The C declaration of a variable (e.g., 'int mode' or 'void *lock')
    """
    return f"{ctype}{name}" if ctype.endswith("*") else f"{ctype} {name}"


def _value(ctype, location):
    """
    The C expression of a parameter that is a register, an address, a
    constant, or computed by an expression
    """
    if location.kind == "register":
        return f"({ctype})ctx->{location.register}"
    if location.kind == "address":
        return f"({ctype})(ctx->{location.register} + {location.offset})"
    if location.kind == "constant":
        return f"({ctype}){location.value}"
    if location.kind == "expression":
        return f"({ctype}){expression_c_code(location.operations)}"
    return f"({ctype}){UNAVAILABLE_VALUES.get(ctype, UNAVAILABLE_DEFAULT)}"


def _render_entry_value_probe(map_name, register):
    """
    A probe at the entry of a function that stores the value of a register
    for the call sites of inlined functions that need it (DW_OP_entry_value)
    """
    return (
        f"BPF_HASH({map_name}, u64, u64);\n"
        "\n"
        f"int {map_name}_save(struct pt_regs *ctx) {{\n"
        "  u64 pid_tgid = bpf_get_current_pid_tgid();\n"
        f"  u64 value = ctx->{register};\n"
        f"  {map_name}.update(&pid_tgid, &value);\n"
        "  return 0;\n"
        "}\n"
    )
