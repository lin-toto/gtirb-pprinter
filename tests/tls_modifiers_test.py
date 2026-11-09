"""Thread-local Local-Exec and Initial-Exec operand modifiers reassemble to the original TLS relocations."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from gtirb_helpers import add_code_block, add_text_section, create_test_module

A = gtirb.SymbolicExpression.Attribute


def run_asm_pprinter(ir):
    with tempfile.TemporaryDirectory() as directory:
        ir.save_protobuf(os.path.join(directory, "test.gtirb"))
        subprocess.run([os.environ.get("PPRINTER_PATH", "gtirb-pprinter"), "test.gtirb", "--asm", "test.s"],
                       cwd=directory, check=True, capture_output=True)
        return Path(directory, "test.s").read_text()


class TlsModifierTest(unittest.TestCase):
    def relocations(self, isa, cases, binutils):
        """Print one code block whose instructions carry 'cases' attributes, assemble it, return its relocations."""
        ir, module = create_test_module(file_format=gtirb.Module.FileFormat.ELF, isa=isa)
        _, interval = add_text_section(module)
        add_code_block(interval, b"".join(code for code, _ in cases))
        tls = gtirb.Symbol("tls_var", payload=gtirb.ProxyBlock(module=module), module=module)
        offset = 0
        for code, attributes in cases:
            interval.symbolic_expressions[offset] = gtirb.SymAddrConst(0, tls, attributes=attributes)
            offset += len(code)
        asm = run_asm_pprinter(ir)
        with tempfile.TemporaryDirectory() as directory:
            source, obj = Path(directory) / "tls.s", Path(directory) / "tls.o"
            source.write_text(asm)
            result = subprocess.run([binutils + "as", "-o", str(obj), str(source)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + asm)
            listing = subprocess.check_output([binutils + "readelf", "-rW", str(obj)], text=True)
        return asm, re.findall(r"(R_\w+)\s+0+\s+tls_var", listing)

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-as"), "requires AArch64 binutils")
    def test_aarch64(self):
        cases = [
            (b"\x22\x00\x40\x91", {A.TPREL, A.HI12}),          # add x2, x1, #0, lsl #12
            (b"\x42\x00\x00\x91", {A.TPREL, A.LO12}),    # add x2, x2, #0
            (b"\x04\x00\xa0\xd2", {A.TPREL, A.G1}),            # movz x4, #0, lsl #16
            (b"\x04\x00\x80\xf2", {A.TPREL, A.G0}),      # movk x4, #0
            (b"\x05\x00\x00\x90", {A.GOT, A.TPREL}),           # adrp x5, 0
            (b"\xa5\x00\x40\xf9", {A.GOT, A.TPREL, A.LO12}),   # ldr x5, [x5]
        ]
        asm, relocations = self.relocations(gtirb.Module.ISA.ARM64, cases, "aarch64-linux-gnu-")
        self.assertEqual(relocations, [
            "R_AARCH64_TLSLE_ADD_TPREL_HI12", "R_AARCH64_TLSLE_ADD_TPREL_LO12_NC",
            "R_AARCH64_TLSLE_MOVW_TPREL_G1", "R_AARCH64_TLSLE_MOVW_TPREL_G0_NC",
            "R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21", "R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC"], asm)


if __name__ == "__main__":
    unittest.main()
