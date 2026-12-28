//===- ElfPrettyPrinter.cpp -------------------------------------*- C++ -*-===//
//
//  Copyright (C) 2019 GrammaTech, Inc.
//
//  This code is licensed under the MIT license. See the LICENSE file in the
//  project root for license terms.
//
//  This project is sponsored by the Office of Naval Research, One Liberty
//  Center, 875 N. Randolph Street, Arlington, VA 22203 under contract #
//  N68335-17-C-0700.  The content of the information does not necessarily
//  reflect the position or policy of the Government and no official
//  endorsement should be inferred.
//
//===----------------------------------------------------------------------===//
#include "ElfPrettyPrinter.hpp"
#include "AuxDataUtils.hpp"
#include "StringUtils.hpp"
#include "driver/Logger.h"

#include "AuxDataSchema.hpp"
#include <cstring>
#define SHT_NULL 0
#define SHT_PROGBITS 1
#define SHT_SYMTAB 2
#define SHT_STRTAB 3
#define SHT_RELA 4
#define SHT_HASH 5
#define SHT_DYNAMIC 6
#define SHT_NOTE 7
#define SHT_NOBITS 8
#define SHT_REL 9
#define SHT_SHLIB 10
#define SHT_DYNSYM 11
#define SHT_INIT_ARRAY 14
#define SHT_FINI_ARRAY 15
#define SHT_PREINIT_ARRAY 16
#define SHT_GROUP 17
#define SHT_SYMTAB_SHNDX 18
#define SHT_NUM 19
#define SHT_LOOS 0x60000000
#define SHT_GNU_ATTRIBUTES 0x6ffffff5
#define SHT_GNU_HASH 0x6ffffff6
#define SHT_GNU_LIBLIST 0x6ffffff7
#define SHT_CHECKSUM 0x6ffffff8
#define SHT_LOSUNW 0x6ffffffa
#define SHT_SUNW_move 0x6ffffffa
#define SHT_SUNW_COMDAT 0x6ffffffb
#define SHT_SUNW_syminfo 0x6ffffffc
#define SHT_GNU_verdef 0x6ffffffd
#define SHT_GNU_verneed 0x6ffffffe
#define SHT_GNU_versym 0x6fffffff
#define SHT_HISUNW 0x6fffffff
#define SHT_HIOS 0x6fffffff
#define SHT_LOPROC 0x70000000
#define SHT_HIPROC 0x7fffffff
#define SHT_LOUSER 0x80000000
#define SHT_HIUSER 0x8fffffff

#define SHF_WRITE (1 << 0)
#define SHF_ALLOC (1 << 1)
#define SHF_EXECINSTR (1 << 2)
#define SHF_MERGE (1 << 4)
#define SHF_STRINGS (1 << 5)
#define SHF_INFO_LINK (1 << 6)
#define SHF_LINK_ORDER (1 << 7)
#define SHF_OS_NONCONFORMING (1 << 8)

#define SHF_GROUP (1 << 9)
#define SHF_TLS (1 << 10)
#define SHF_COMPRESSED (1 << 11)
#define SHF_MASKOS 0x0ff00000
#define SHF_MASKPROC 0xf0000000
#define SHF_ORDERED (1 << 30)
#define SHF_EXCLUDE (1U << 31)

#define SHN_UNDEF 0
#define SHN_LORESERVE 0xff00
#define SHN_LOPROC 0xff00
#define SHN_HIPROC 0xff1f
#define SHN_LOOS 0xff20
#define SHN_HIOS 0xff3f
#define SHN_ABS 0xfff1
#define SHN_COMMON 0xfff2
#define SHN_XINDEX 0xffff
#define SHN_HIRESERVE 0xffff

namespace gtirb_pprint {
static const std::unordered_set<std::string> PLTSections = {".plt", ".plt.sec",
                                                            ".plt.got"};

ElfPrettyPrinter::ElfPrettyPrinter(gtirb::Context& context_,
                                   const gtirb::Module& module_,
                                   const ElfSyntax& syntax_,
                                   const PrintingPolicy& policy_)
    : PrettyPrinterBase(context_, module_, syntax_, policy_),
      elfSyntax(syntax_) {

  skipVersionSymbols();
  computeFunctionAliases();
}

void ElfPrettyPrinter::skipVersionSymbols() {
  const auto SymbolVersions = aux_data::getSymbolVersions(module);
  if (!SymbolVersions) {
    return;
  }
  auto& [SymVerDefs, SymVersNeeded, SymVersionEntries] = *SymbolVersions;
  for (auto& [VerId, VerDef] : SymVerDefs) {
    auto& VerNames = std::get<0>(VerDef);
    for (const std::string& VerName : VerNames) {
      policy.skipSymbols.insert(VerName);
    }
  }
  for (auto& [Library, VersionMap] : SymVersNeeded) {
    for (auto& [VerId, VerName] : VersionMap) {
      policy.skipSymbols.insert(VerName);
    }
  }
}

void ElfPrettyPrinter::computeFunctionAliases() {
  for (const auto* Symbol : FunctionSymbols) {
    if (!Symbol->getAddress()) {
      continue;
    }
    for (const auto& Alias : module.findSymbols(*Symbol->getAddress())) {
      if (&Alias == Symbol) {
        continue;
      }
      auto AliasSymInfo = aux_data::getElfSymbolInfo(Alias);
      if (AliasSymInfo &&
          (AliasSymInfo->Type == "FUNC" || AliasSymInfo->Type == "GNU_IFUNC")) {
        FunctionAliases[Symbol].insert(&Alias);
      }
    }
  }
}

void ElfPrettyPrinter::printInstruction(std::ostream& os,
                                        const gtirb::CodeBlock& block,
                                        const cs_insn& inst,
                                        const gtirb::Offset& offset) {
  // LOOP/LOOPE/LOOPNE have only an 8-bit displacement encoding. Rewriting
  // and section growth can move a symbolic destination out of that range,
  // and GNU as cannot promote these instructions. Always route the short
  // branch through a nearby label and use an ordinary near JMP for the real
  // destination. The sequence preserves the count update, flags, and both
  // taken/fall-through behavior.
  if (inst.id == X86_INS_LOOP || inst.id == X86_INS_LOOPE ||
      inst.id == X86_INS_LOOPNE) {
    printComments(os, offset, inst.size);
    printPrototype(os, block, offset);
    printCFIDirectives(os, offset);

    std::stringstream TakenName;
    std::stringstream DoneName;
    TakenName << ".Lgtirb_x86_loop_taken_" << std::hex << inst.address;
    DoneName << ".Lgtirb_x86_loop_done_" << std::hex << inst.address;

    if (inst.detail->x86.prefix[3] == X86_PREFIX_ADDRSIZE) {
      os << syntax.tab() << "  .byte 0x67\n";
    }
    os << syntax.tab() << "  " << ascii_str_tolower(inst.mnemonic) << ' '
       << TakenName.str() << '\n';
    os << syntax.tab() << "  jmp " << DoneName.str() << '\n';
    os << TakenName.str() << ":\n";

    std::stringstream TargetLine;
    printEA(TargetLine, gtirb::Addr(inst.address));
    TargetLine << "  jmp ";
    printOperandList(TargetLine, block, inst);
    printCommentableLine(TargetLine, os, gtirb::Addr(inst.address));
    os << '\n';
    os << DoneName.str() << ":\n";
    return;
  }

  // String instructions have only implicit operands. Capstone can omit REP
  // prefixes, and the operand-free MOVS spelling loses address-size/segment
  // overrides. There are no encoded addresses to relocate, so keep their bytes.
  bool IsString = false;
  if (module.getISA() == gtirb::ISA::X64 ||
      module.getISA() == gtirb::ISA::IA32) {
    const uint8_t Opcode = inst.detail->x86.opcode[0];
    IsString = (Opcode >= 0xa4 && Opcode <= 0xa7) ||
               (Opcode >= 0xaa && Opcode <= 0xaf);
  }

  // GNU as versions accepted by this project do not consistently recognize
  // the operand-free INT1 mnemonic.  Printing INT1/INT3 as `int $N` is not a
  // safe substitute: that form is two bytes, while the native opcodes are one
  // byte.  Emit their exact bytes so later addresses remain unchanged.
  if (IsString || inst.id == X86_INS_INT1 || inst.id == X86_INS_INT3) {
    printComments(os, offset, inst.size);
    printPrototype(os, block, offset);
    printCFIDirectives(os, offset);

    for (uint8_t I = 0; I < inst.size; ++I) {
      std::stringstream Line;
      printEA(Line, gtirb::Addr(inst.address + I));
      printByte(Line, static_cast<std::byte>(inst.bytes[I]));
      printCommentableLine(Line, os, gtirb::Addr(inst.address + I));
      os << '\n';
    }
    return;
  }

  // Recent GNU assemblers reject Capstone's textual `bnd jcc` spelling even
  // though they accept and disassemble the original MPX branch encoding.  Keep
  // the F2 prefix as an explicit byte and print the underlying branch normally.
  // This preserves the exact encoding while retaining a symbolic branch operand
  // that can be relocated when blocks move.
  const std::string_view Mnemonic(inst.mnemonic);
  if (inst.size > 1 && inst.bytes[0] == X86_PREFIX_REPNE &&
      Mnemonic.substr(0, 4) == "bnd ") {
    const gtirb::SymbolicExpression* BranchTarget = nullptr;
    const auto* Interval = block.getByteInterval();
    if (Interval && Interval->getAddress()) {
      const uint8_t ImmediateOffset = inst.detail->x86.encoding.imm_offset;
      BranchTarget = Interval->getSymbolicExpression(
          gtirb::Addr(inst.address + ImmediateOffset) -
          *Interval->getAddress());
    }

    // Without a symbolic target, spelling the branch operand as its decoded
    // absolute address can make GNU as promote a short Jcc to its near form.
    // Preserve all original bytes in that case.  A symbolic target permits the
    // relocatable prefix-plus-branch form below.
    if (!BranchTarget) {
      printComments(os, offset, inst.size);
      printPrototype(os, block, offset);
      printCFIDirectives(os, offset);
      for (uint8_t I = 0; I < inst.size; ++I) {
        std::stringstream Line;
        printEA(Line, gtirb::Addr(inst.address + I));
        printByte(Line, static_cast<std::byte>(inst.bytes[I]));
        printCommentableLine(Line, os, gtirb::Addr(inst.address + I));
        os << '\n';
      }
      return;
    }

    os << syntax.tab() << "  .byte 0xf2\n";
    cs_insn Unprefixed = inst;
    const std::string_view BranchMnemonic = Mnemonic.substr(4);
    std::memset(Unprefixed.mnemonic, 0, sizeof(Unprefixed.mnemonic));
    std::memcpy(Unprefixed.mnemonic, BranchMnemonic.data(),
                BranchMnemonic.size());
    PrettyPrinterBase::printInstruction(os, block, Unprefixed, offset);
    return;
  }

  // The x87 environment/state mnemonics do not encode their memory width.
  // An operand-size override selects 14/94 bytes instead of 28/108 bytes;
  // Capstone prints the same mnemonic for both. Preserve just the prefix so
  // a symbolic memory operand can still be relocated normally.
  if ((module.getISA() == gtirb::ISA::X64 ||
       module.getISA() == gtirb::ISA::IA32) &&
      inst.detail->x86.prefix[2] == X86_PREFIX_OPSIZE &&
      (inst.id == X86_INS_FLDENV || inst.id == X86_INS_FNSTENV ||
       inst.id == X86_INS_FRSTOR || inst.id == X86_INS_FNSAVE)) {
    os << syntax.tab() << "  .byte 0x66\n";
  }

  // Print explicit directives for instruction prefixes needed for @TLSGD
  // relocations, which require a fixed 16-byte instruction sequence.
  if (inst.id == X86_INS_LEA &&
      inst.detail->x86.prefix[2] == X86_PREFIX_OPSIZE) {

    gtirb::Addr ea(inst.address);

    uint8_t dispOffset = inst.detail->x86.encoding.disp_offset;
    const gtirb::SymbolicExpression* symbolic =
        block.getByteInterval()->getSymbolicExpression(
            ea + dispOffset - *block.getByteInterval()->getAddress());

    if (symbolic) {
      if (const auto* expr = std::get_if<gtirb::SymAddrConst>(symbolic)) {
        if (expr->Attributes.count(gtirb::SymAttribute::TLSGD)) {
          TlsGdSequence = true;
          os << syntax.tab() << "  .byte 0x66\n";
        }
      }
    }
  } else if (TlsGdSequence && inst.id == X86_INS_CALL) {
    os << syntax.tab() << "  .value 0x6666\n";
    os << syntax.tab() << "  rex64\n";
    TlsGdSequence = false;
  } else if (TlsGdSequence) {
    LOG_ERROR << "Incorrect code sequence for @TLSGD relocation.\n";
    TlsGdSequence = false;
  }

  PrettyPrinterBase::printInstruction(os, block, inst, offset);
}

void ElfPrettyPrinter::printSectionHeaderDirective(
    std::ostream& os, const gtirb::Section& section) {
  const std::string& sectionName = syntax.formatSectionName(section.getName());
  os << syntax.section() << ' ' << sectionName;
}

void ElfPrettyPrinter::printSectionProperties(std::ostream& os,
                                              const gtirb::Section& section) {

  if (auto SectionProperties = aux_data::getSectionProperties(section)) {
    auto& [type, flags] = *SectionProperties;
    os << " ,\"";
    if (flags & SHF_WRITE)
      os << "w";
    if (flags & SHF_ALLOC)
      os << "a";
    if (flags & SHF_EXECINSTR)
      os << "x";
    os << "\"";
    if (type == SHT_PROGBITS)
      os << "," << elfSyntax.attributePrefix() << "progbits";
    if (type == SHT_NOBITS)
      os << "," << elfSyntax.attributePrefix() << "nobits";
  }
}

void ElfPrettyPrinter::printSectionFooterDirective(
    std::ostream& os, const gtirb::Section& section) {
  os << syntax.comment() << " end section " << section.getName() << '\n';
}

void ElfPrettyPrinter::printByte(std::ostream& os, std::byte byte) {
  std::ios_base::fmtflags flags = os.flags();
  os << syntax.byteData() << " 0x" << std::hex << static_cast<uint32_t>(byte);
  os.flags(flags);
}

bool ElfPrettyPrinter::isSkippedEhFrameBeginSymbol(
    const gtirb::Symbol& Symbol) const {
  if (Symbol.getName() != "__EH_FRAME_BEGIN__") {
    return false;
  }

  const gtirb::Section* Section = nullptr;
  if (const auto* Code = Symbol.getReferent<gtirb::CodeBlock>()) {
    if (const auto* ByteInterval = Code->getByteInterval()) {
      Section = ByteInterval->getSection();
    }
  } else if (const auto* Data = Symbol.getReferent<gtirb::DataBlock>()) {
    if (const auto* ByteInterval = Data->getByteInterval()) {
      Section = ByteInterval->getSection();
    }
  } else if (const auto Address = Symbol.getAddress()) {
    if (const auto Container = getContainerSection(*Address)) {
      Section = *Container;
    }
  }

  return Section && Section->getName() == ".eh_frame" &&
         shouldSkip(policy, *Section);
}

const gtirb::Symbol* ElfPrettyPrinter::getSkippedEhFrameBeginSymbol() const {
  for (const auto& Symbol : module.symbols_by_name()) {
    if (isSkippedEhFrameBeginSymbol(Symbol)) {
      return &Symbol;
    }
  }
  return nullptr;
}

void ElfPrettyPrinter::printHeader(std::ostream& OS) {
  if (const auto* Symbol = getSkippedEhFrameBeginSymbol()) {
    // Gas emits CFI-generated .eh_frame records in subsection zero.  Define
    // the standard GCC anchor before those records so reprinted startup code
    // registers the regenerated unwind table rather than a stale address.
    OS << ".pushsection .eh_frame,\"a\",@progbits\n"
       << ".subsection 0\n";
    printSymbolDefinition(OS, *Symbol);
    OS << ".popsection\n";
  }
}

void ElfPrettyPrinter::printFooter(std::ostream& OS) {
  if (getSkippedEhFrameBeginSymbol()) {
    // Crtend normally contributes the terminal zero record.  Policies that
    // reprint startup code also link with -nostartfiles, so emit that record
    // after Gas's subsection-zero CFI records in subsection one.
    OS << ".pushsection .eh_frame,\"a\",@progbits\n"
       << ".subsection 1\n"
       << ".long 0\n"
       << ".popsection\n";
  }
}

bool ElfPrettyPrinter::printSymbolReference(std::ostream& OS,
                                            const gtirb::Symbol* Symbol) {
  if (Symbol && isSkippedEhFrameBeginSymbol(*Symbol)) {
    OS << getSymbolName(*Symbol);
    return false;
  }
  return PrettyPrinterBase::printSymbolReference(OS, Symbol);
}

void ElfPrettyPrinter::printSymbolHeader(std::ostream& os,
                                         const gtirb::Symbol& sym) {
  if (auto SymbolInfo = aux_data::getElfSymbolInfo(sym)) {
    auto Version = aux_data::getSymbolVersionString(sym);

    // Do not print symbol headers for default attributes.
    if (SymbolInfo->Binding == "LOCAL" && SymbolInfo->Visibility == "DEFAULT" &&
        (SymbolInfo->Type == "NOTYPE" || SymbolInfo->Type == "NONE") &&
        !Version) {
      return;
    }
    // We never print FILE symbols.
    if (SymbolInfo->Type == "FILE") {
      return;
    }
    auto Name = getSymbolName(sym);
    printBar(os, false);

    if (Version) {
      if (policy.IgnoreSymbolVersions) {
        LOG_WARNING << "Ignored symbol version for " << Name << *Version
                    << "\n";
      } else {
        os << elfSyntax.symVer() << ' ' << Name << "," << sym.getName();
        // If there is no disambiguation we rename the symbol rather
        // than create and alias (@@@ instead of @@).
        if (Name == sym.getName() && (*Version).substr(0, 2) == "@@") {
          os << "@";
        }
        os << *Version << '\n';
      }
    }

    if (SymbolInfo->Binding == "LOCAL") {
      // do nothing
    } else if (SymbolInfo->Binding == "GLOBAL") {
      os << syntax.global() << ' ' << Name << '\n';
    } else if (SymbolInfo->Binding == "WEAK") {
      os << elfSyntax.weak() << ' ' << Name << '\n';
    } else if (SymbolInfo->Binding == "UNIQUE" ||
               SymbolInfo->Binding == "GNU_UNIQUE") {
      os << elfSyntax.global() << ' ' << Name << '\n';
    } else {
      assert(!"unknown binding in elfSymbolInfo!");
    }

    if (SymbolInfo->Visibility == "DEFAULT") {
      // do nothing
    } else if (SymbolInfo->Visibility == "HIDDEN") {
      os << elfSyntax.hidden() << ' ' << Name << '\n';
    } else if (SymbolInfo->Visibility == "PROTECTED") {
      os << elfSyntax.protected_() << ' ' << Name << '\n';
    } else if (SymbolInfo->Visibility == "INTERNAL") {
      os << elfSyntax.internal() << ' ' << Name << '\n';
    } else {
      assert(!"unknown visibility in elfSymbolInfo!");
    }
    printSymbolType(os, Name, *SymbolInfo);
    if (SymbolInfo->Type == "OBJECT" || SymbolInfo->Type == "TLS") {
      printSymbolSize(os, Name, *SymbolInfo);
    }
    printBar(os, false);
  }
}

void ElfPrettyPrinter::printSymbolType(
    std::ostream& os, std::string& Name,
    const aux_data::ElfSymbolInfo& SymbolInfo) {
  static const std::unordered_map<std::string, std::string> TypeNameConversion =
      {
          {"FUNC", "function"},  {"OBJECT", "object"},
          {"NOTYPE", "notype"},  {"NONE", "notype"},
          {"TLS", "tls_object"}, {"GNU_IFUNC", "gnu_indirect_function"},
      };
  auto TypeNameIt = TypeNameConversion.find(SymbolInfo.Type);
  if (TypeNameIt == TypeNameConversion.end()) {
    assert(!"unknown type in elfSymbolInfo!");
  } else {
    const auto& TypeName =
        (SymbolInfo.Binding == "UNIQUE" || SymbolInfo.Binding == "GNU_UNIQUE")
            ? "gnu_unique_object"
            : TypeNameIt->second;
    os << elfSyntax.type() << ' ' << Name << ", " << elfSyntax.attributePrefix()
       << TypeName << "\n";
  }
}

void ElfPrettyPrinter::printSymbolSize(
    std::ostream& OS, std::string& Name,
    const aux_data::ElfSymbolInfo& SymbolInfo) {
  auto Size = SymbolInfo.Size;
  if (Size != 0) {
    OS << elfSyntax.symSize() << ' ' << Name << ", " << Size << "\n";
  }
}

void ElfPrettyPrinter::printFunctionEnd(std::ostream& OS,
                                        const gtirb::Symbol& FunctionSymbol) {
  std::string FunctionName = getSymbolName(FunctionSymbol);
  OS << elfSyntax.symSize() << ' ' << FunctionName << ", . - " << FunctionName
     << "\n";
}

void ElfPrettyPrinter::printSymExprSuffix(std::ostream& OS,
                                          const gtirb::SymAttributeSet& Attrs,
                                          bool IsNotBranch) {
  if (Attrs.count(gtirb::SymAttribute::PLT)) {
    if (!IsNotBranch) {
      OS << "@PLT";
    }
  } else if (Attrs.count(gtirb::SymAttribute::GOT)) {
    if (Attrs.count(gtirb::SymAttribute::PCREL)) {
      OS << "@GOTPCREL";
    } else if (Attrs.count(gtirb::SymAttribute::NTPOFF)) {
      OS << "@GOTNTPOFF";
    } else if (Attrs.count(gtirb::SymAttribute::TPOFF)) {
      OS << "@GOTTPOFF";
    } else {
      OS << "@GOT";
    }
  } else if (Attrs.count(gtirb::SymAttribute::GOTOFF)) {
    OS << "@GOTOFF";
  } else if (Attrs.count(gtirb::SymAttribute::TPOFF)) {
    OS << "@TPOFF";
  } else if (Attrs.count(gtirb::SymAttribute::NTPOFF)) {
    OS << "@NTPOFF";
  } else if (Attrs.count(gtirb::SymAttribute::INDNTPOFF)) {
    OS << "@INDNTPOFF";
  } else if (Attrs.count(gtirb::SymAttribute::DTPOFF)) {
    OS << "@DTPOFF";
  } else if (Attrs.count(gtirb::SymAttribute::TLSGD)) {
    OS << "@TLSGD";
  } else if (Attrs.count(gtirb::SymAttribute::TLSLD)) {
    OS << "@TLSLD";
  } else if (Attrs.count(gtirb::SymAttribute::TLSLDM)) {
    OS << "@TLSLDM";
  } else if (Attrs.count(gtirb::SymAttribute::TLSDESC)) {
    OS << "@TLSDESC";
  } else if (Attrs.count(gtirb::SymAttribute::TLSCALL)) {
    OS << "@TLSCALL";
  }
}

void ElfPrettyPrinter::printSymbolDefinition(std::ostream& Stream,
                                             const gtirb::Symbol& Symbol) {
  printSymbolHeader(Stream, Symbol);
  PrettyPrinterBase::printSymbolDefinition(Stream, Symbol);
}

void ElfPrettyPrinter::printSymbolDefinitionRelativeToPC(
    std::ostream& os, const gtirb::Symbol& sym, gtirb::Addr pc) {
  printSymbolHeader(os, sym);

  os << elfSyntax.set() << ' ' << getSymbolName(sym) << ", "
     << syntax.programCounter();
  auto symAddr = *sym.getAddress();
  if (symAddr > pc) {
    os << " + " << (symAddr - pc);
  } else if (symAddr < pc) {
    os << " - " << (pc - symAddr);
  }
  os << "\n";
}

const gtirb::Section* IsExternalPLTSym(const gtirb::Symbol& Sym) {
  if (Sym.getAddress()) {
    if (auto Info = aux_data::getElfSymbolInfo(Sym)) {
      if (Info->Binding == "GLOBAL" || Info->Binding == "WEAK") {
        if (auto Block = Sym.getReferent<gtirb::CodeBlock>()) {
          if (auto ByteInterval = Block->getByteInterval()) {
            if (auto Section = ByteInterval->getSection()) {
              std::string SectName = Section->getName();
              if (PLTSections.find(SectName) != PLTSections.end()) {
                return Section;
              }
            }
          }
        }
      }
    }
  }
  return nullptr;
}

void ElfPrettyPrinter::printIntegralSymbols(std::ostream& os) {
  PrettyPrinterBase::printIntegralSymbols(os);

  // Print integral symbols attached to the PLT.
  for (const auto& sym : module.symbols_by_name()) {
    auto Section = IsExternalPLTSym(sym);
    if (Section && shouldSkip(policy, *Section)) {
      // Symbol is attached to the .plt, but it is skipped.
      // In such cases, we need to emit the symbol definition, ensuring
      // that we link with the correct symbol version (if versions
      // exist).
      printUndefinedSymbol(os, sym);
    }
  }
}

void ElfPrettyPrinter::printIntegralSymbol(std::ostream& Stream,
                                           const gtirb::Symbol& Symbol) {

  printSymbolHeader(Stream, Symbol);

  Stream << elfSyntax.set() << ' ' << getSymbolName(Symbol) << ", "
         << *Symbol.getAddress() << '\n';
}

void ElfPrettyPrinter::printUndefinedSymbol(std::ostream& Stream,
                                            const gtirb::Symbol& Symbol) {

  // Print communal symbols directive.
  if (auto SymbolInfo = aux_data::getElfSymbolInfo(Symbol)) {
    // Symbol with section index set to SHN_COMMON.
    if (SymbolInfo->SectionIndex == SHN_COMMON) {

      std::string Name = Symbol.getName();
      uint64_t Size = SymbolInfo->Size;
      uint64_t Align = 0;
      if (auto Alignment = aux_data::getAlignment(Symbol.getUUID(), module)) {
        Align = *Alignment;
      }

      // .comm IDENT,SIZE,ALIGN
      Stream << ".comm " << Name << "," << Size;
      if (Align > 0) {
        Stream << "," << Align;
      }
      Stream << "\n";
      return;
    }
  }

  printSymbolHeader(Stream, Symbol);
}

void ElfPrettyPrinter::printSymbolicDataType(
    std::ostream& os,
    const gtirb::ByteInterval::ConstSymbolicExpressionElement& SEE,
    uint64_t Size, std::optional<std::string> Type) {
  if (Type && *Type == "uleb128") {
    os << elfSyntax.uleb128();
  } else if (Type && *Type == "sleb128") {
    os << elfSyntax.sleb128();
  } else {
    PrettyPrinterBase::printSymbolicDataType(os, SEE, Size, Type);
  }
}

void ElfPrettyPrinter::printString(std::ostream& Stream,
                                   const gtirb::DataBlock& Block,
                                   uint64_t Offset, bool NullTerminated) {
  Stream << (NullTerminated ? elfSyntax.string() : elfSyntax.ascii()) << " \"";

  auto Bytes = Block.bytes<uint8_t>();
  auto It = boost::make_iterator_range(Bytes.begin() + Offset, Bytes.end());
  for (auto Byte : It) {
    if (Byte != 0) {
      Stream << syntax.escapeByte(Byte);
    }
  }

  Stream << '"';
}

std::optional<uint64_t>
ElfPrettyPrinter::getAlignment(const gtirb::CodeBlock& Block) {
  // If the symbol is exported, ensure the block is aligned.
  // This is currently implemented only for code blocks because sometimes
  // data blocks occur inside other regions of data that must be contiguous,
  // and alignment in the middle may break up these data blocks.

  if (auto Align = PrettyPrinterBase::getAlignment(Block)) {
    return Align;
  }

  for (const auto& Sym : module.findSymbols(Block)) {
    if (auto SymbolInfo = aux_data::getElfSymbolInfo(Sym)) {

      if (SymbolInfo->Binding == "LOCAL" ||
          SymbolInfo->Visibility != "DEFAULT") {
        continue;
      }

      // exported symbol detected; ensure alignment is preserved
      return PrettyPrinterBase::getAlignment(*Block.getAddress());
    }
  }
  return std::nullopt;
}

const gtirb::Symbol* ElfPrettyPrinter::getBestSymbol(
    const std::set<const gtirb::Symbol*, CmpSymPtr>& Symbols) const {
  // Prioritize linker-visible bindings over local symbols. A hidden global
  // (for example a CRT handle referenced by a newly linked object) must keep
  // its name too: hidden visibility restricts dynamic preemption, not static
  // linkage. Letting a same-name local keep it changes external bindings.
  // If all the ambiguous symbols have versions,
  // choose the one with the base version.
  std::set<const gtirb::Symbol*, CmpSymPtr> Globals;
  for (auto& Symbol : Symbols) {
    auto Info = aux_data::getElfSymbolInfo(*Symbol);
    if (!Info || Info->Binding == "LOCAL") {
      continue;
    }
    if (aux_data::hasBaseVersion(*Symbol)) {
      Globals.clear();
      Globals.insert(Symbol);
      break;
    }
    Globals.insert(Symbol);
  }
  if (Globals.size() > 0) {
    return *(Globals.begin());
  } else {
    return PrettyPrinterBase::getBestSymbol(Symbols);
  }
}

bool ElfPrettyPrinterFactory::isStaticBinary(
    const gtirb::Module& Module) const {
  return Module.findSections(".dynamic").empty();
}

const PrintingPolicy& ElfPrettyPrinterFactory::defaultPrintingPolicy(
    const gtirb::Module& Module) const {
  return isStaticBinary(Module) ? *findNamedPolicy("static")
                                : *findNamedPolicy("complete");
}

ElfPrettyPrinterFactory::ElfPrettyPrinterFactory() {
  // A dynamic link writes its own .interp. Printing the original as well
  // makes the linker concatenate both, storing the interpreter path twice.
  std::unordered_set<std::string> dynamicSkipSections = {
      ".comment", ".eh_frame_hdr", ".eh_frame", ".fini",
      ".got",     ".got.plt",      ".init",     ".interp",
      ".rela.dyn", ".rela.plt"};
  dynamicSkipSections.insert(PLTSections.begin(), PLTSections.end());

  registerNamedPolicy(
      "dynamic",
      PrintingPolicy{
          /// Functions to avoid printing.
          {"call_weak_fn", "deregister_tm_clones", "_dl_relocate_static_pie",
           "__do_global_dtors_aux", "frame_dummy", "_start",
           "register_tm_clones", "__libc_csu_fini", "__libc_csu_init",
           "__x86.get_pc_thunk.ax", "__x86.get_pc_thunk.bp",
           "__x86.get_pc_thunk.bx", "__x86.get_pc_thunk.cx",
           "__x86.get_pc_thunk.di", "__x86.get_pc_thunk.dx",
           "__x86.get_pc_thunk.si"},

          /// Symbols to avoid printing.
          {"__bss_start", "__data_start", "__dso_handle", "_fp_hw",
           "_IO_stdin_used", "__TMC_END__"},

          /// Sections to avoid printing.
          dynamicSkipSections,

          /// Sections with possible data object exclusion.
          {".fini_array", ".init_array"},
          /// Extra compiler arguments.
          {},
      });

  registerNamedPolicy("static",
                      PrintingPolicy{
                          /// Functions to avoid printing.
                          {},
                          /// Symbols to avoid printing.
                          {},
                          /// Sections to avoid printing.
                          {".eh_frame", ".rela.plt"},
                          /// Sections with possible data object exclusion.
                          {},
                          /// Extra compiler arguments.
                          {"-static", "-nostartfiles"},
                      });

  std::unordered_set<std::string> completeSkipSections = {
      ".eh_frame_hdr", ".eh_frame", ".got",      ".got.plt",
      ".interp",       ".rela.dyn", ".rela.plt"};
  completeSkipSections.insert(PLTSections.begin(), PLTSections.end());

  registerNamedPolicy(
      "complete",
      PrintingPolicy{
          /// Functions to avoid printing.
          {},
          /// Symbols to avoid printing.
          {},
          /// Sections to avoid printing.
          completeSkipSections,
          /// Sections with possible data object exclusion.
          {},
          /// Extra compiler arguments.
          // Disable startup files. Functions from startup files should be
          // reprinted and assembled from the GTIRB, and will not be
          // re-linked.
          // Do not use default libs. We explicitly add all libraries to the
          // command line. This also disables static libgcc.a; functions from
          // it should not need to be re-linked because they should be printed
          // as part of the assembly.
          {"-nostartfiles", "-nodefaultlibs"},
      });
}

} // namespace gtirb_pprint
