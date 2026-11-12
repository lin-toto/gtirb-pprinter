"""SHLL's implicit source-element shift must survive assembly and relayout."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from gtirb_helpers import add_code_block, add_text_section, create_test_module


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-as'), 'AArch64 binutils required')
class Arm64ShiftLongTest(unittest.TestCase):
    def assemble(self, source, root):
        obj, raw = root/'code.o', root/'code.bin'
        result = subprocess.run(['aarch64-linux-gnu-as', '-o', obj],
                                input=source+'\n', capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr+'\n'+source)
        subprocess.run(['aarch64-linux-gnu-objcopy', '-O', 'binary', '-j', '.text', obj, raw],
                       check=True, capture_output=True)
        return raw.read_bytes()

    def test_all_element_widths_and_both_halves(self):
        instructions = [
            'shll v0.8h, v1.8b, #8', 'shll2 v0.8h, v1.16b, #8',
            'shll v0.4s, v1.4h, #16', 'shll2 v0.4s, v1.8h, #16',
            'shll v0.2d, v1.2s, #32', 'shll2 v0.2d, v1.4s, #32',
            # Related opcodes already have explicit immediate operands.
            'ushll v0.4s, v1.4h, #8', 'ushll2 v0.4s, v1.8h, #8',
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for instruction in instructions:
                with self.subTest(instruction=instruction):
                    encoded = self.assemble(instruction, root)
                    ir, module = create_test_module(file_format=gtirb.Module.FileFormat.ELF,
                                                    isa=gtirb.Module.ISA.ARM64)
                    _, interval = add_text_section(module, address=0x1000)
                    nop = bytes.fromhex('1f2003d5')
                    add_code_block(interval, nop)
                    add_code_block(interval, encoded)
                    ir.save_protobuf(root/'test.gtirb')
                    subprocess.run([os.environ.get('PPRINTER_PATH', 'gtirb-pprinter'),
                                    root/'test.gtirb', '--asm', root/'test.S'],
                                   check=True, capture_output=True)
                    assembly = (root/'test.S').read_text()
                    self.assertEqual(self.assemble(assembly, root), nop+encoded, assembly)


if __name__ == '__main__':
    unittest.main(verbosity=2)
