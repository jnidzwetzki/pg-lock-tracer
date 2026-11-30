#!/usr/bin/env python3

import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from elftools.elf.elffile import ELFFile

from pg_lock_tracer.dwarf_sites import (
    AARCH64,
    X86_64,
    ArgLocation,
    DwarfSiteResolver,
    Site,
    architecture_of,
    constant_location,
    expression_c_code,
    find_debug_info,
    location_from_operations,
    render_sites,
)

# A static function that is inlined into two callers (once with a constant
# argument) and has an out-of-line copy because its address is taken
FIXTURE = """
static volatile long counter;

__attribute__((noinline)) static void sink(void *lock, int mode) {
  counter += (long)lock + mode;
}

static void grant(void *lock, int mode) {
  sink(lock, mode);
  counter++;
}

void caller_constant(void *lock) { grant(lock, 7); }

void caller_register(void *lock, int mode) { grant(lock, mode); }

void (*volatile keep)(void *, int) = grant;

int main(void) {
  caller_constant(0);
  caller_register(0, 1);
  keep(0, 2);
  return 0;
}
"""

GRANT_ARGS = (("lock", "void *"), ("mode", "int"))


def no_entry():
    return None


class LocationTests(unittest.TestCase):
    def test_register(self):
        """
        A parameter in a register
        """
        location = location_from_operations([("DW_OP_reg5", [])], no_entry)
        self.assertEqual(ArgLocation("register", register="di"), location)

        location = location_from_operations([("DW_OP_regx", [14])], no_entry)
        self.assertEqual(ArgLocation("register", register="r14"), location)

    def test_register_offset(self):
        """
        A parameter in memory (register + offset) or computed from a register
        """
        location = location_from_operations([("DW_OP_breg7", [16])], no_entry)
        self.assertEqual(ArgLocation("memory", register="sp", offset=16), location)

        location = location_from_operations(
            [("DW_OP_breg3", [-8]), ("DW_OP_stack_value", [])], no_entry
        )
        self.assertEqual(ArgLocation("address", register="bx", offset=-8), location)

    def test_constant(self):
        """
        A parameter that is a constant
        """
        for operations in (
            [("DW_OP_lit7", []), ("DW_OP_stack_value", [])],
            [("DW_OP_constu", [7]), ("DW_OP_stack_value", [])],
            [("DW_OP_implicit_value", [[7, 0, 0, 0]])],
        ):
            location = location_from_operations(operations, no_entry)
            self.assertEqual(ArgLocation("constant", value=7), location)

    def test_entry_value(self):
        """
        A parameter that is the value of a register at the entry of the
        function that contains the call site
        """
        operations = [
            ("DW_OP_entry_value", [[("DW_OP_reg4", [])]]),
            ("DW_OP_stack_value", []),
        ]

        location = location_from_operations(operations, lambda: 0x1000)
        self.assertEqual(
            ArgLocation("entry_value", register="si", entry_address=0x1000), location
        )

        # Unknown function entry
        location = location_from_operations(operations, no_entry)
        self.assertEqual("unavailable", location.kind)

    def test_frame_base(self):
        """
        A parameter relative to the frame base (e.g., a pointer to a local
        variable of the function that contains the call site)
        """
        frame_base = lambda: ("bp", 16)  # noqa: E731

        location = location_from_operations(
            [("DW_OP_fbreg", [-80]), ("DW_OP_stack_value", [])], no_entry, frame_base
        )
        self.assertEqual(ArgLocation("address", register="bp", offset=-64), location)

        location = location_from_operations(
            [("DW_OP_fbreg", [-80])], no_entry, frame_base
        )
        self.assertEqual(ArgLocation("memory", register="bp", offset=-64), location)

        # Unknown frame base
        location = location_from_operations(
            [("DW_OP_fbreg", [-80])], no_entry, lambda: None
        )
        self.assertEqual("unavailable", location.kind)

    def test_unavailable(self):
        """
        Unsupported locations
        """
        for operations in (
            [],
            [("DW_OP_fbreg", [-16])],
            [("DW_OP_reg17", [])],
            [("DW_OP_reg0", []), ("DW_OP_piece", [4])],
        ):
            location = location_from_operations(operations, no_entry)
            self.assertEqual("unavailable", location.kind, operations)

    def test_describe(self):
        """
        Human readable descriptions of the locations
        """
        for location, description in (
            (ArgLocation("register", register="si"), "%rsi"),
            (ArgLocation("register", register="r9"), "%r9"),
            (ArgLocation("memory", register="sp", offset=16), "memory at %rsp+16"),
            (ArgLocation("address", register="bx", offset=-8), "%rbx-8"),
            (ArgLocation("constant", value=7), "constant 7"),
            (ArgLocation("unavailable"), "optimized out"),
        ):
            self.assertEqual(description, location.describe())

        entry_value = ArgLocation("entry_value", register="si", entry_address=0x100)
        self.assertEqual(
            "%rsi at the entry of LockAcquireExtended",
            entry_value.describe("LockAcquireExtended"),
        )
        self.assertEqual("%rsi at the entry of 0x100", entry_value.describe())


class Aarch64LocationTests(unittest.TestCase):
    """
    Locations with the DWARF register numbers of arm64 (x0 ... x30, sp)
    """

    def location(self, operations, function_entry=no_entry, frame_base=None):
        return location_from_operations(operations, function_entry, frame_base, AARCH64)

    def test_register(self):
        location = self.location([("DW_OP_reg19", [])])
        self.assertEqual(ArgLocation("register", register="regs[19]"), location)

        location = self.location([("DW_OP_regx", [30])])
        self.assertEqual(ArgLocation("register", register="regs[30]"), location)

    def test_register_offset(self):
        location = self.location([("DW_OP_breg31", [16])])
        self.assertEqual(ArgLocation("memory", register="sp", offset=16), location)

        location = self.location([("DW_OP_breg29", [-8]), ("DW_OP_stack_value", [])])
        self.assertEqual(
            ArgLocation("address", register="regs[29]", offset=-8), location
        )

    def test_entry_value(self):
        operations = [
            ("DW_OP_entry_value", [[("DW_OP_reg1", [])]]),
            ("DW_OP_stack_value", []),
        ]
        location = self.location(operations, lambda: 0x1000)
        self.assertEqual(
            ArgLocation("entry_value", register="regs[1]", entry_address=0x1000),
            location,
        )

    def test_unavailable(self):
        """
        SIMD registers (v0 ... v31 are DWARF registers 64 ... 95) and the
        DWARF registers between sp and them are not supported
        """
        for operations in ([("DW_OP_regx", [64])], [("DW_OP_regx", [32])]):
            self.assertEqual("unavailable", self.location(operations).kind)

    def test_describe(self):
        for location, description in (
            (ArgLocation("register", register="regs[19]"), "x19"),
            (ArgLocation("memory", register="sp", offset=16), "memory at sp+16"),
            (ArgLocation("address", register="regs[29]", offset=-8), "x29-8"),
        ):
            self.assertEqual(description, location.describe(arch=AARCH64))

        entry_value = ArgLocation(
            "entry_value", register="regs[1]", entry_address=0x100
        )
        self.assertEqual(
            "x1 at the entry of LockAcquireExtended",
            entry_value.describe("LockAcquireExtended", AARCH64),
        )


# A location from the PGDG packages of PostgreSQL 17 (relation of an inlined
# copy of sequence_close): an element of an array that is read via a pointer,
# relation = *(*(*(r12 + 16) + (s32)rbx * 8) + 8)
ARRAY_ELEMENT = [
    ("DW_OP_breg3", [0]),
    ("DW_OP_const1u", [32]),
    ("DW_OP_shl", []),
    ("DW_OP_const1u", [32]),
    ("DW_OP_shra", []),
    ("DW_OP_lit3", []),
    ("DW_OP_shl", []),
    ("DW_OP_breg12", [16]),
    ("DW_OP_deref", []),
    ("DW_OP_plus", []),
    ("DW_OP_deref", []),
    ("DW_OP_plus_uconst", [8]),
]


class ExpressionTests(unittest.TestCase):
    """
    Locations that are computed by DWARF expressions of several operations
    """

    def test_memory_expression(self):
        """
        An expression without DW_OP_stack_value computes the address of the
        value
        """
        location = location_from_operations(ARRAY_ELEMENT, no_entry)

        self.assertEqual("expression_memory", location.kind)
        self.assertEqual(
            "memory at *((((%rbx << 32) >> 32) << 3) + *(%r12+16)) + 8",
            location.describe(),
        )

    def test_value_expression(self):
        """
        An expression with DW_OP_stack_value computes the value
        """
        location = location_from_operations(
            [
                ("DW_OP_breg5", [0]),
                ("DW_OP_deref_size", [4]),
                ("DW_OP_lit1", []),
                ("DW_OP_minus", []),
                ("DW_OP_stack_value", []),
            ],
            no_entry,
        )

        self.assertEqual("expression", location.kind)
        self.assertEqual(
            (
                ("register", "di", 0),
                ("deref", 4),
                ("constant", 1),
                ("binary", "DW_OP_minus"),
            ),
            location.operations,
        )
        self.assertEqual("*u32(%rdi) - 1", location.describe())

    def test_frame_base(self):
        """
        DW_OP_fbreg in an expression is relative to the frame base
        """
        location = location_from_operations(
            [("DW_OP_fbreg", [-528]), ("DW_OP_deref", []), ("DW_OP_plus_uconst", [72])],
            no_entry,
            lambda: ("bp", 16),
        )
        self.assertEqual("memory at *(%rbp-512) + 72", location.describe())

        # Unknown frame base
        location = location_from_operations(
            [("DW_OP_fbreg", [-528]), ("DW_OP_deref", [])], no_entry, lambda: None
        )
        self.assertEqual("unavailable", location.kind)

    def test_stack_operations(self):
        """
        Operations that rearrange the stack
        """
        location = location_from_operations(
            [
                ("DW_OP_breg3", [0]),
                ("DW_OP_lit2", []),
                ("DW_OP_swap", []),
                ("DW_OP_over", []),
                ("DW_OP_minus", []),
                ("DW_OP_mul", []),
                ("DW_OP_dup", []),
                ("DW_OP_drop", []),
                ("DW_OP_stack_value", []),
            ],
            no_entry,
        )
        # 2 * (%rbx - 2)
        self.assertEqual("2 * (%rbx - 2)", location.describe())

    def test_aarch64(self):
        location = location_from_operations(
            [
                ("DW_OP_breg19", [8]),
                ("DW_OP_deref", []),
                ("DW_OP_breg31", [0]),
                ("DW_OP_plus", []),
            ],
            no_entry,
            arch=AARCH64,
        )
        self.assertEqual("memory at *(x19+8) + sp", location.describe(arch=AARCH64))
        self.assertIn("ctx->regs[19]", expression_c_code(location.operations))

    def test_unsupported(self):
        """
        Expressions with unsupported operations or a stack underflow
        """
        for operations in (
            [("DW_OP_plus", [])],
            [("DW_OP_lit1", []), ("DW_OP_plus", []), ("DW_OP_stack_value", [])],
            [("DW_OP_breg3", [0]), ("DW_OP_deref_size", [3])],
            [("DW_OP_breg3", [0]), ("DW_OP_piece", [4])],
            [("DW_OP_addr", [0x1000]), ("DW_OP_deref", [])],
            [("DW_OP_bregx", [64, 0]), ("DW_OP_deref", [])],
        ):
            location = location_from_operations(operations, no_entry)
            self.assertEqual("unavailable", location.kind, operations)


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class ExpressionCodeTests(unittest.TestCase):
    """
    Compile the generated C code of expressions with a stand-in for pt_regs
    and the memory reads, and check the values they compute
    """

    PROGRAM = """
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t u64;
typedef int64_t s64;
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define DEREF(size, type)                                                 \\
  static u64 dwarf_deref_##size(u64 address) {                          \\
    type value;                                                         \\
    memcpy(&value, (void *)(uintptr_t)address, sizeof(value));          \\
    return value;                                                       \\
  }
DEREF(1, u8)
DEREF(2, u16)
DEREF(4, u32)
DEREF(8, u64)

struct regs { u64 bx, r12, di; };

int main(void) {
  struct { u64 relation; long relid; } record = {0, 1234};
  void *array[4] = {0, 0, &record, 0};
  struct { u64 pad[2]; void **array; } holder = {{0, 0}, array};
  u32 counter = 42;

  struct regs registers;
  struct regs *ctx = &registers;
  /* index 2 in the lower 32 bits, garbage in the upper ones */
  registers.bx = 0xdeadbeef00000002ULL;
  registers.r12 = (u64)(uintptr_t)&holder;
  registers.di = (u64)(uintptr_t)&counter;

  long relid = 0;
  memcpy(&relid, (void *)(uintptr_t)(__ADDRESS__), sizeof(relid));
  printf("%ld\\n", relid);

  int value = (int)__VALUE__;
  printf("%d\\n", value);

  /* A negative index (-2 in the lower 32 bits) with the arithmetic shift */
  registers.bx = 0x00000000fffffffeULL;
  printf("%lld\\n", (long long)(s64)(__INDEX__));
  return 0;
}
"""

    def test_generated_code(self):
        address = expression_c_code(
            location_from_operations(ARRAY_ELEMENT, no_entry).operations
        )
        value = expression_c_code(
            location_from_operations(
                [
                    ("DW_OP_breg5", [0]),
                    ("DW_OP_deref_size", [4]),
                    ("DW_OP_lit1", []),
                    ("DW_OP_minus", []),
                    ("DW_OP_stack_value", []),
                ],
                no_entry,
            ).operations
        )
        # The index part of the array element: (s32)rbx << 3
        index = expression_c_code(
            location_from_operations(ARRAY_ELEMENT[:7], no_entry).operations
        )

        program = (
            self.PROGRAM.replace("__ADDRESS__", address)
            .replace("__VALUE__", value)
            .replace("__INDEX__", index)
        )

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "expression.c"
            binary = Path(directory) / "expression"
            source.write_text(program)
            subprocess.run(["gcc", "-O0", "-o", str(binary), str(source)], check=True)
            output = subprocess.run(
                [str(binary)], check=True, capture_output=True, text=True
            ).stdout.split()

        # relid of the record, the counter - 1, and -2 * 8
        self.assertListEqual(["1234", "41", "-16"], output)


class ConstantValueTests(unittest.TestCase):
    """
    Parameters with a DW_AT_const_value attribute (and no location)
    """

    def test_constant_value(self):
        attribute = mock.Mock(value=7)
        self.assertEqual(ArgLocation("constant", value=7), constant_location(attribute))

        # DW_FORM_block: the bytes of the value
        attribute = mock.Mock(value=[0xFE, 0xFF, 0xFF, 0xFF])
        self.assertEqual(
            ArgLocation("constant", value=-2), constant_location(attribute)
        )

        # Too large for a parameter of the probed functions
        attribute = mock.Mock(value=list(range(16)))
        self.assertEqual("unavailable", constant_location(attribute).kind)


class ArchitectureTests(unittest.TestCase):
    def test_architecture_of(self):
        """
        The architecture is taken from the ELF header
        """
        self.assertIs(X86_64, architecture_of({"e_machine": "EM_X86_64"}))
        self.assertIs(AARCH64, architecture_of({"e_machine": "EM_AARCH64"}))
        self.assertIsNone(architecture_of({"e_machine": "EM_RISCV"}))

    def test_unsupported_architecture(self):
        """
        The resolver refuses the debug information of other architectures
        """
        with self.assertRaises(ValueError):
            DwarfSiteResolver({"e_machine": "EM_RISCV"})


class RenderTests(unittest.TestCase):
    def test_shared_programs(self):
        """
        Sites that read their parameters from the same locations share one
        generated function
        """
        args = (
            ("relation", "void *", ArgLocation("register", register="di")),
            ("lockmode", "int", ArgLocation("register", register="si")),
        )
        sites = [
            (Site("table_close", address, "inlined", args), "handle_table_close")
            for address in (0x100, 0x200)
        ]
        other = Site(
            "table_close",
            0x300,
            "inlined",
            (args[0], ("lockmode", "int", ArgLocation("constant", value=1))),
        )
        sites.append((other, "handle_table_close"))

        code, probes = render_sites(sites)

        self.assertEqual(2, code.count("int site_table_close_"))
        self.assertListEqual(
            [
                ("site_table_close_100", 0x100),
                ("site_table_close_100", 0x200),
                ("site_table_close_300", 0x300),
            ],
            probes,
        )

    def test_render_sites(self):
        """
        Generate the probes of two sites
        """
        entry_value = ArgLocation("entry_value", register="si", entry_address=0x100)
        first = Site(
            "GrantLock",
            0x200,
            "inlined",
            (
                ("lock", "void *", ArgLocation("register", register="r9")),
                ("lockmode", "int", entry_value),
            ),
        )
        second = Site(
            "FastPathGrantRelationLock",
            0x300,
            "inlined",
            (
                ("relid", "u32", ArgLocation("unavailable")),
                ("lockmode", "int", entry_value),
            ),
        )

        code, probes = render_sites(
            [(first, "handle_lock_grant"), (second, "handle_lock_fastpath_grant")]
        )

        # The entry value is stored once and used by both sites
        self.assertEqual(1, code.count("BPF_HASH(entry_value_100_si, u64, u64);"))
        self.assertListEqual(
            [
                ("entry_value_100_si_save", 0x100),
                ("site_GrantLock_200", 0x200),
                ("site_FastPathGrantRelationLock_300", 0x300),
            ],
            probes,
        )

        self.assertIn("void *lock = (void *)ctx->r9;", code)
        self.assertIn("handle_lock_grant(ctx, lock, lockmode);", code)
        self.assertIn("u32 relid = (u32)0;", code)
        self.assertIn(
            "int lockmode = lockmode_entry ? (int)*lockmode_entry : (int)-1;", code
        )

    def test_render_expressions(self):
        """
        Parameters computed by expressions, with the functions to read memory
        """
        location = location_from_operations(ARRAY_ELEMENT, no_entry)
        site = Site(
            "sequence_close",
            0x200,
            "inlined",
            (
                ("relation", "void *", location),
                ("lockmode", "int", ArgLocation("constant", value=1)),
            ),
        )

        code, _ = render_sites([(site, "handle_table_close")])

        self.assertEqual(1, code.count("static __always_inline u64 dwarf_deref_8("))
        self.assertIn(
            "bpf_probe_read_user(&relation, sizeof(relation), (void *)((dwarf_deref_8(",
            code,
        )

        # No functions to read memory without expressions that need them
        code, _ = render_sites(
            [(Site("x", 0x300, "inlined", (site.args[1],)), "handle_x")]
        )
        self.assertNotIn("dwarf_deref", code)

    def test_render_sites_aarch64(self):
        """
        On arm64, the registers are elements of ctx->regs, which must not
        end up in the names of the entry value maps
        """
        entry_value = ArgLocation(
            "entry_value", register="regs[1]", entry_address=0x100
        )
        site = Site(
            "GrantLock",
            0x200,
            "inlined",
            (
                ("lock", "void *", ArgLocation("register", register="regs[19]")),
                ("lockmode", "int", entry_value),
                ("other", "u64", ArgLocation("memory", register="sp", offset=8)),
            ),
            arch=AARCH64,
        )

        code, probes = render_sites([(site, "handle_lock_grant")])

        self.assertIn("BPF_HASH(entry_value_100_regs_1, u64, u64);", code)
        self.assertIn("u64 value = ctx->regs[1];", code)
        self.assertIn("void *lock = (void *)ctx->regs[19];", code)
        self.assertIn("(void *)(ctx->sp + 8)", code)
        self.assertListEqual(
            [("entry_value_100_regs_1_save", 0x100), ("site_GrantLock_200", 0x200)],
            probes,
        )


def toolchain(machine, triple):
    """
    The prefix of the compiler and binutils for an architecture: '' for the
    native toolchain, the target triple for a cross toolchain (e.g.,
    'aarch64-linux-gnu-'), or None if there is no toolchain
    """
    if platform.machine() == machine and shutil.which("gcc"):
        return ""
    if shutil.which(f"{triple}-gcc"):
        return f"{triple}-"
    return None


class ResolverTestsMixin:
    """
    Tests of the resolver with binaries compiled for an architecture. The
    debug information is read in Python, so the binaries of a cross
    compiler can be resolved on any host.
    """

    # The prefix of the toolchain (see toolchain())
    prefix = None

    # The register of the first parameter in the calling convention
    first_parameter = None

    # The canonical frame address at the entry of a function
    entry_cfa = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.source = Path(cls.tmpdir.name) / "fixture.c"
        cls.source.write_text(FIXTURE)
        cls.binary = cls.compile("fixture")

    @classmethod
    def compile(cls, name, *flags):
        """
        Compile the fixture into a binary with debug information
        """
        binary = Path(cls.tmpdir.name) / name
        subprocess.run(
            [
                f"{cls.prefix}gcc",
                "-O2",
                "-g",
                "-Wl,--build-id",
                *flags,
                "-o",
                str(binary),
                str(cls.source),
            ],
            check=True,
        )
        return binary

    @classmethod
    def tearDownClass(cls):
        cls.tmpdir.cleanup()

    def test_find_sites(self):
        """
        Find the out-of-line and the inlined copies of a function
        """
        resolver = DwarfSiteResolver(find_debug_info(self.binary))
        sites = resolver.find_sites("grant", "fixture.c", GRANT_ARGS)

        kinds = sorted(site.kind for site in sites)
        self.assertListEqual(["inlined", "inlined", "out_of_line"], kinds)

        # The out-of-line copy gets the parameters via the calling convention
        out_of_line = next(site for site in sites if site.kind == "out_of_line")
        self.assertEqual(
            ArgLocation("register", register=self.first_parameter),
            out_of_line.args[0][2],
        )

        # One inlined copy is called with the constant 7
        modes = [site.args[1][2] for site in sites if site.kind == "inlined"]
        self.assertIn(ArgLocation("constant", value=7), modes)

        # The functions the copies are inlined into (which callers inline the
        # function depends on the compiler, e.g., a call can be a tail call)
        callers = [site.caller for site in sites if site.kind == "inlined"]
        self.assertNotIn(None, callers)
        self.assertIn("caller_constant", callers)
        self.assertIsNone(out_of_line.caller)

    def test_find_sites_lto(self):
        """
        Find the inlined copies in a build with link time optimization. The
        compile units created by LTO have a base address of 0, and inlined
        copies without DW_AT_entry_pc have a range list that sets its own
        base address (DW_RLE_base_address), which must be used.
        """
        binary = self.compile("fixture_lto", "-flto")
        resolver = DwarfSiteResolver(find_debug_info(binary))
        sites = resolver.find_sites("grant", "fixture.c", GRANT_ARGS)

        self.assertNotIn(0, [site.address for site in sites])

        kinds = sorted(site.kind for site in sites)
        self.assertListEqual(["inlined", "inlined", "out_of_line"], kinds)

        # The copy called with the constant 7 (caller_constant, inlined into
        # main by LTO) has no DW_AT_entry_pc, only a range list
        modes = [site.args[1][2] for site in sites if site.kind == "inlined"]
        self.assertIn(ArgLocation("constant", value=7), modes)

    def test_canonical_frame_address(self):
        """
        The canonical frame address from the call frame information, at the
        entry of a function it is the stack pointer (+ 8 for the return
        address on x86_64)
        """
        resolver = DwarfSiteResolver(find_debug_info(self.binary))
        with self.binary.open("rb") as binary:
            symbols = ELFFile(binary).get_section_by_name(".symtab")
            main = symbols.get_symbol_by_name("main")[0]["st_value"]

        self.assertEqual(self.entry_cfa, resolver.canonical_frame_address(main))
        self.assertIsNone(resolver.canonical_frame_address(0))

        # The call frame information is read from the binary, if the debug
        # information is a separate file
        stripped, debug_file = self.split_debug_info("cfa")
        with debug_file.open("rb") as debug:
            resolver = DwarfSiteResolver(ELFFile(debug), stripped)
            self.assertEqual(self.entry_cfa, resolver.canonical_frame_address(main))

    def test_unknown_function(self):
        """
        Functions that do not exist have no sites
        """
        resolver = DwarfSiteResolver(find_debug_info(self.binary))
        self.assertListEqual([], resolver.find_sites("missing", "fixture.c", ()))

    def test_no_debug_info(self):
        """
        Binaries without debug information
        """
        stripped = Path(self.tmpdir.name) / "stripped"
        subprocess.run(
            [f"{self.prefix}objcopy", "--strip-debug", str(self.binary), str(stripped)],
            check=True,
        )
        self.assertIsNone(find_debug_info(stripped))

    def split_debug_info(self, name):
        """
        Split the binary into a stripped binary and a separate debug file
        (like the -dbgsym packages of the distributions)
        """
        directory = Path(self.tmpdir.name) / name
        directory.mkdir()
        stripped = directory / "fixture"
        debug_file = directory / "fixture.debug"
        subprocess.run(
            [
                f"{self.prefix}objcopy",
                "--only-keep-debug",
                str(self.binary),
                str(debug_file),
            ],
            check=True,
        )
        subprocess.run(
            [f"{self.prefix}objcopy", "--strip-debug", str(self.binary), str(stripped)],
            check=True,
        )
        return stripped, debug_file

    def assert_sites_found(self, binary):
        resolver = DwarfSiteResolver(find_debug_info(binary))
        sites = resolver.find_sites("grant", "fixture.c", GRANT_ARGS)
        self.assertEqual(3, len(sites))

    def test_debug_info_by_build_id(self):
        """
        Find the debug information in the build-id based path
        """
        stripped, debug_file = self.split_debug_info("build_id")

        notes = ELFFile(open(stripped, "rb")).get_section_by_name(  # noqa: SIM115
            ".note.gnu.build-id"
        )
        build_id = next(notes.iter_notes())["n_desc"]

        debug_dir = Path(self.tmpdir.name) / "build_id" / "debug"
        build_id_file = debug_dir / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"
        build_id_file.parent.mkdir(parents=True)
        debug_file.rename(build_id_file)

        with mock.patch("pg_lock_tracer.dwarf_sites.DEBUG_DIR", debug_dir):
            self.assert_sites_found(stripped)

    def test_debug_info_by_debuglink(self):
        """
        Find the debug information referenced by the .gnu_debuglink section
        """
        stripped, debug_file = self.split_debug_info("debuglink")
        subprocess.run(
            [
                f"{self.prefix}objcopy",
                f"--add-gnu-debuglink={debug_file}",
                str(stripped),
            ],
            check=True,
            cwd=debug_file.parent,
        )

        self.assert_sites_found(stripped)

    def test_link_time_optimization(self):
        """
        With link time optimization, the copies of a function are part of the
        '<artificial>' compile units created by the linker, while the compile
        unit of the source file contains only the declaration
        """
        binary = self.compile("fixture_lto", "-flto")
        resolver = DwarfSiteResolver(find_debug_info(binary))
        sites = resolver.find_sites("grant", "fixture.c", GRANT_ARGS)

        kinds = [site.kind for site in sites]
        self.assertEqual(1, kinds.count("out_of_line"))
        self.assertIn("inlined", kinds)

        inlined = [site for site in sites if site.kind == "inlined"]
        self.assertTrue(any(not site.unavailable_args for site in inlined))

    @unittest.skipUnless(shutil.which("dwz"), "needs dwz")
    def test_dwz_supplementary_file(self):
        """
        Debug information compressed with dwz (like the -dbgsym packages of
        Debian and Ubuntu) moves parts of the debug information, such as the
        function names, into a supplementary file
        """
        directory = Path(self.tmpdir.name) / "dwz"
        directory.mkdir()
        binaries = [self.compile(f"dwz/fixture{i}") for i in range(2)]
        subprocess.run(
            ["dwz", "-m", "common.debug", "-M", "common.debug"]
            + [binary.name for binary in binaries],
            check=True,
            cwd=directory,
        )

        elf = ELFFile(open(binaries[0], "rb"))  # noqa: SIM115
        self.assertIsNotNone(elf.get_section_by_name(".gnu_debugaltlink"))

        self.assert_sites_found(binaries[0])

        # The debug information is unusable without the supplementary file
        (directory / "common.debug").unlink()
        self.assertIsNone(find_debug_info(binaries[0]))


@unittest.skipIf(
    toolchain("x86_64", "x86_64-linux-gnu") is None, "needs gcc for x86_64"
)
class X86_64ResolverTests(ResolverTestsMixin, unittest.TestCase):
    prefix = toolchain("x86_64", "x86_64-linux-gnu")
    first_parameter = "di"
    entry_cfa = ("sp", 8)


@unittest.skipIf(
    toolchain("aarch64", "aarch64-linux-gnu") is None, "needs gcc for aarch64"
)
class Aarch64ResolverTests(ResolverTestsMixin, unittest.TestCase):
    prefix = toolchain("aarch64", "aarch64-linux-gnu")
    first_parameter = "regs[0]"
    entry_cfa = ("sp", 0)
