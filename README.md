GTIRB Pretty Printer
====================

## This Fork

This is the printer of [Teapot](https://github.com/titech-caras/teapot/tree/multiarch), a fork of
[GrammaTech/gtirb-pprinter](https://github.com/GrammaTech/gtirb-pprinter). You need it to use Teapot, to build
[Teapot's ddisasm](https://github.com/lin-toto/ddisasm), or to print RISC-V programs. For anything else, use the original.

What it adds ([all differences](CHANGELOG.md#fork)):

- RISC-V assembly for RV64GC and RV32GC (`--syntax riscv`, chosen by itself for RISC-V files).
- The original bytes for instructions that an assembler would encode in another way or does not know.
- Thread-local references on AArch64 and RISC-V.
- A failure exit code when the assembly cannot be printed completely.
- Capstone 6 instead of Capstone 5.

Use the branch `master`. It is tested with ELF programs for x86-64, AArch64 and RISC-V. Do not use it for ARM32: with
Capstone 6 it prints some instructions wrongly.

Teapot's Docker image contains this fork with the matching versions of GTIRB and ddisasm. The build compiles them from
source, which takes a while:

```sh
git clone -b multiarch https://github.com/titech-caras/teapot
cd teapot
docker build -t teapot-eval .
```

To build without Docker, follow Teapot's [Dockerfile](https://github.com/titech-caras/teapot/blob/multiarch/Dockerfile).
GrammaTech's packages contain the original, not this fork.

## Overview

A pretty printer from the [GTIRB](https://github.com/grammatech/gtirb)
intermediate representation for binary analysis and reverse
engineering to gas-syntax assembly code.


## Building

The pretty-printer uses C++17, and requires a compiler which supports
that standard such as gcc 7, clang 6, or MSVC 2017.

To build and install the pretty printer, the following requirements
should be installed:

* [GTIRB](https://github.com/grammatech/gtirb).
* [Capstone](http://www.capstone-engine.org/) 6.0.0 (tested with 6.0.0-Alpha11).
* [Boost](https://www.boost.org/), version 1.67.0 or later.
  * Requires the libraries:
    * filesystem
    * program_options
    * system

Note that these versions are newer than what your package manager may provide
by default: This is true on Ubuntu 18, Debian 10, and others. Prefer building
these dependencies from sources to avoid versioning problems.

Use the following options to configure cmake:
- You can tell CMake which compiler to use with
  `-DCMAKE_CXX_COMPILER=<compiler>`.
- Normally CMake will find GTIRB automatically, but if it does not you
  can pass `-Dgtirb_DIR=<path-to-gtirb-build>`.
- gtirb-pprinter can make use of GTIRB in static library form (instead of
  shared library form, the default) if you use the flag
  `-DGTIRB_PPRINTER_BUILD_SHARED_LIBS=OFF`.
- Furthermore, if you want to produce a `gtirb-pprinter` executable that links
  statically, specify `-DGTIRB_PPRINTER_STATIC_DRIVERS=ON`.
- You can configure CMake to use a custom location for Capstone by specifying
  `-DCMAKE_LIBRARY_PATH=<path-to-capstone>`.
- You can use vcpkg on Windows to provide some dependencies by passing
  `-DCMAKE_TOOLCHAIN_FILE=<path-to-vcpkg\scripts\buildsystems\vcpkg.cmake>`.

Once the dependencies are installed, you can configure and build as follows:

```sh
cmake ./ -Bbuild
cd build
make
```

## Installing
See the [GTIRB readme](https://github.com/GrammaTech/gtirb/#installing).

## Usage

### Generate reassembleable assembly code
Pretty print the GTIRB for a simple hello world executable to an
assembly file named `hello.S`, assemble this file with the GNU
assembler to an object file named `hello.o`, and link this object file
into an executable.

```sh
gtirb-pprinter hello.gtirb --asm hello.S
as hello.S -o hello.o
ld hello.o -o hello
./hello
```
### Generate a new binary
The `--binary` flag to gtirb-pprinter generates a new binary by
calling `gcc` directly.

```sh
gtirb-pprinter hello.gtirb --binary hello
```

If the program is for another architecture, name its compiler, for example `--use-gcc riscv64-linux-gnu-gcc`.

This option admits an argument `--library-paths` or `-L` to
specify additional paths where libraries might be located.

For example:
```sh
gtirb-pprinter hello.gtirb --binary hello -L . -L /usr/local/lib
```

### Dummy .so
In some cases, it is desirable to rebuild a dynamically linked ELF executable
without any of the libraries to which it is linked (e.g., if rebuilding an
executable from another system).

Normally, the linker needs to have the libraries in order to link with them.
However, the `--dummy-so` option generates fake libraries that contain the
required symbols used by the binary, which is sufficient for running the
linker. An example is shown:

```sh
gtirb-pprinter hello.gtirb --binary hello --dummy-so=yes
```

### Very large programs

Python programs cannot write GTIRB files above 2 GiB. With `--symbolic-expression-sidecar FILE`, the printer reads the
symbolic expressions of the code from a second file, which Teapot writes for large programs. It checks every record and
stops before it writes any output if one is wrong.

## RISC-V

The two halves of a PC-relative address belong together: the symbol in `%pcrel_lo` must stand at the AUIPC that computes
the upper half. The printer does not search for a matching AUIPC. It stops with an error in these cases:

- The symbol does not stand at an AUIPC with a symbolic upper half.
- The instruction with the lower half uses another base register than the AUIPC writes. This is allowed only if the
  frontend has proved the pair (`riscvSpilledPcrelAnchors` or `riscvRelocationBackedPcrelAnchors` below), or if the printer
  itself can follow the value through copies and stack slots in the same block.

Rules for a program that rewrites GTIRB:

- When you insert code in front of an AUIPC, keep its symbol at the AUIPC.
- Do not forward such a symbol to an external function.
- A direct jump stays a direct jump. If its target can get out of range, replace the jump yourself; the printer does not
  take a register for it.

## AuxData Used by the Pretty Printer

Generating assembly depends on a number of additional pieces of information
beyond the symbols and instruction/data bytes in the IR. The pretty printer
expects this information to be available in a number of
[AuxData](https://github.com/GrammaTech/gtirb/blob/master/README.md#auxiliary-data)
objects stored with the IR. We document the expected keys along with the
associated types and contents in this table.

| Key              | Type                                           | Purpose                                                                                                                              |
|------------------|------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| comments         | `std::map<gtirb::Offset, std::string>`           | Per-instruction or data element comments.                                                                                          |
| functionEntries    | `std::map<gtirb::UUID, std::set<gtirb::UUID>>` | UUIDs of the blocks that are entry points of functions.                                                                                              |
| symbolForwarding | `std::map<gtirb::UUID, gtirb::UUID>`           | Map from symbols to other symbols. This table is used to forward symbols due to relocations or due to the use of plt and got tables. |
| encodings            | `std::map<gtirb::UUID,std::string>`            | Map from (typed) data objects to the encoding of the data,  expressed as a std::string containing an assembler encoding specifier: "string", "uleb128" or "sleb128".     |
| sectionProperties | `std::map<gtirb::UUID, std::tuple<uint64_t, uint64_t>>` | Map from section UUIDs to tuples with the section types and flags. |
| cfiDirectives   | `std::map<gtirb::Offset, std::vector<std::tuple<std::string, std::vector<int64_t>, gtirb::UUID>>>` | Map from Offsets to  vector of cfi directives. A cfi directive contains: a string describing the directive, a vector  of numeric arguments, and an optional symbolic argument (represented with the UUID of the symbol). |
| elfSymbolInfo | `std::map<gtirb::UUID, std::tuple<uint64_t, std::string, std::string, std::string, uint64_t>>` | On ELF targets only: Map from symbols to their type, binding, and visibility categories. |
| archInfo | `std::map<std::string, std::string>` | Extra facts about the architecture. `ISA` is `RISCV32` or `RISCV64` for RISC-V modules, whose GTIRB ISA is `ValidButUnsupported`. `features` is a list of words; `mte` allows the instructions of the AArch64 Memory Tagging Extension. |
| riscvSpilledPcrelAnchors | `std::set<uint64_t>` | Addresses of AUIPC instructions whose lower halves the frontend has proved, although they use another register. |
| riscvRelocationBackedPcrelAnchors | `std::set<gtirb::UUID>` | Symbols at AUIPC instructions whose lower halves are all proved by relocations. |

Symbols in `elfSymbolInfo` with the section index `SHN_ABS` are constants; `--layout` does not move them.

An element with the encoding `uleb128` or `sleb128` and a symbolic expression is printed as the expression. On RISC-V, a
`uleb128` difference needs an assembler and a linker with ULEB128 relocations if the code between the two symbols can
shrink. A `sleb128` difference can need `.option norelax` for that code.

## AuxData Used by the Binary Printer

In order to generate new binaries, gtirb-binary-printer also uses the following tables:

| Key              | Type                             | Purpose                                                                          |
|------------------|----------------------------------|----------------------------------------------------------------------------------|
| libraries        | `std::vector<std::string>`       | Names of the libraries that are needed.                                          |
| libraryPaths     | `std::vector<std::string>`       | Paths contained in the rpath of the binary                                       |
| elfStackExec     | `bool` |  Stack executable flag specified by PT_GNU_STACK segment in ELF files. Binary-printed with `-Wl,-z,stack,[no]execstack` |
| elfStackSize     | `uint64_t` | Stack size specified by PT_GNU_STACK segment in ELF files. Binary-printed with `-Wl,-z,stack-size=value`. |
