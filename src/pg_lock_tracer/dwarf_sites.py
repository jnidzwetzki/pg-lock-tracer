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
   in the file referenced by the .gnu_debuglink section.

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

   The frame base of DW_OP_fbreg is usually the canonical frame address
   (CFA, DW_OP_call_frame_cfa), which is a register + offset (e.g., %rbp +
   16) at each address. It is read from the call frame information
   (.eh_frame) of the binary.

   All other locations (or parameters that are optimized out) are
   reported as unavailable.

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

from elftools.dwarf.callframe import FDE
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.dwarf.locationlists import (
    BaseAddressEntry,
    LocationExpr,
    LocationParser,
)
from elftools.dwarf.ranges import BaseAddressEntry as RangeBaseAddressEntry
from elftools.elf.elffile import ELFFile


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
      unavailable - the value is optimized out
    """

    kind: str
    register: str | None = None
    offset: int = 0
    value: int = 0
    entry_address: int = 0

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
    based path (e.g., installed by the -dbgsym packages), and in the file
    referenced by the .gnu_debuglink section. Binaries of an architecture
    that is not supported (see ARCHITECTURES) have no usable debug
    information.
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

    return None


def _open_elf(path):
    """
    Open an ELF file. The stream loader opens the supplementary debug file
    referenced by the .gnu_debugaltlink section of debug information that is
    compressed with dwz (e.g., the -dbgsym packages of Debian and Ubuntu).
    These files contain parts of the debug information, such as the names
    of the functions.
    """
    return ELFFile(open(path, "rb"), _supplementary_file_loader(path))


def _supplementary_file_loader(path):
    def load(name):
        return open(_supplementary_file(path, name), "rb")

    return load


def _supplementary_file(path, name):
    """
    The path of the supplementary debug file with the given name, which is
    referenced by the debug file at path, or None if it does not exist
    """
    name = Path(name)

    if not name.is_absolute():
        candidates = [Path(path).parent / name]
    else:
        candidates = [name]
        # Debug files installed below another directory than /usr/lib/debug
        if name.is_relative_to("/usr/lib/debug"):
            candidates.append(DEBUG_DIR / name.relative_to("/usr/lib/debug"))

    return next((c for c in candidates if c.is_file()), None)


def _usable_debug_info(elf):
    """
    Does the ELF file contain debug information, and is the supplementary
    debug file it references (if any) available?
    """
    if not elf.get_section_by_name(".debug_info"):
        return False

    altlink = elf.get_section_by_name(".gnu_debugaltlink")
    if altlink is None:
        return True

    name = os.fsdecode(altlink.data().split(b"\x00", 1)[0])
    return _supplementary_file(elf.stream.name, name) is not None


def _debug_file_candidates(binary, elf):
    """
    Possible locations of the separate debug file of the binary
    """
    build_id_section = elf.get_section_by_name(".note.gnu.build-id")
    if build_id_section:
        for note in build_id_section.iter_notes():
            if note["n_type"] == "NT_GNU_BUILD_ID":
                build_id = note["n_desc"]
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
        if param_die is None or "DW_AT_location" not in param_die.attributes:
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

    if len(ops) != 1:
        return ArgLocation("unavailable")

    name, args = ops[0]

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

    return ArgLocation("unavailable")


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
            elif location.kind == "memory":
                prologue.append(
                    f"  {declaration} = 0;\n"
                    f"  bpf_probe_read_user(&{name}, sizeof({name}), "
                    f"(void *)(ctx->{location.register} + {location.offset}));\n"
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
    The C expression of a parameter that is a register, an address, or a
    constant
    """
    if location.kind == "register":
        return f"({ctype})ctx->{location.register}"
    if location.kind == "address":
        return f"({ctype})(ctx->{location.register} + {location.offset})"
    if location.kind == "constant":
        return f"({ctype}){location.value}"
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
