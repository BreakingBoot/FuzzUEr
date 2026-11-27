#!/usr/bin/env python3
r"""Assert the three detection classes added on 2026-11-27 are wired end to end.

All three came out of comparing our 18-class board against the DVSH benchmark a
collaborator ran on the Simics QSP board. Two of them needed no new detection machinery
at all -- the capability was already in the tree and nothing exercised it -- and saying
which is which is the point of this file.

  global-buffer-overflow   Already worked. clang instruments globals unless passed
                           -mllvm -asan-globals=0, nothing in SAN_FLAGS passes it,
                           __asan_register_globals -> register_global ->
                           PoisonGlobalRedZone writes kAsanGlobalRedzoneMagic, and all
                           four report paths map that byte to this class name. The only
                           thing missing was a case that reads past a global.

  use-after-scope          Gated OFF by -fno-sanitize-address-use-after-scope, and the
                           recorded reason for leaving it off does not survive reading:
                           all four stack/alloca hooks did an UNCONDITIONAL SerialOutput
                           on entry, and the compiler calls them on scope entry and exit
                           of every instrumented block. The verdict that enabling it
                           "#GPs the boot" was measured with those prints in place, at
                           ~87us per character on a polled port. Prints gone, knob added;
                           the question is now askable and is still open.

  smm-callout              The region check existed only in AsanMemoryLibRepStr's
                           CopyMem/SetMem interceptors, and the SMM sections resolve
                           AsanLib but leave BaseMemoryLib uninstrumented -- so no SMI
                           handler's own code had ever been region-checked and the class
                           read as absent when it was unreachable. Mapping the Asan
                           memory library into SMM is a CLOSED experiment (EVAL-1 runs
                           42496944636 and 42633354713: 282995 iterations to 66, because
                           that library ships a rival __asan_load1 and displaces
                           AsanLib's gated, deduping path). So the check moved onto
                           AsanLib's own access path instead, which every instrumented
                           module already links.

The assertions that matter most here are the negative ones. Nothing in a build log would
say that -mllvm -asan-globals=0 had appeared, or that AsanMemoryLibRepStr had been mapped
into an SMM section again -- the first silently deletes a class, the second silently
costs the campaign its budget, and both look like a clean build.
"""

import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FORK = os.path.join(ROOT, 'eval_source', 'edk2')

FAILED = PASSED = 0


def check(what, ok, detail=''):
    global FAILED, PASSED
    if ok:
        PASSED += 1
        print(f'  [OK]   {what}')
    else:
        FAILED += 1
        print(f'  [FAIL] {what}' + (f'\n         {detail}' if detail else ''))


def read(*parts):
    try:
        return io.open(os.path.join(*parts), encoding='utf-8',
                       errors='replace').read()
    except OSError:
        return ''


def nocomment(text):
    """Strip C comments, so an assertion cannot be satisfied by prose about it."""
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    return re.sub(r'//[^\n]*', ' ', text)


def main():
    bench_h = read(FORK, 'MdePkg/Include/Protocol/SanBench.h')
    memory_c = read(FORK, 'MdeModulePkg/Universal/SanBenchDxe/SanBenchMemory.c')
    drive_c = read(FORK, 'MdeModulePkg/Application/SanBenchDrive/SanBenchDrive.c')
    smm_c = read(FORK, 'MdeModulePkg/Universal/SanBenchSmm/SanBenchSmm.c')
    plat = read(FORK, 'OvmfPkg/OvmfPkgX64.dsc')
    inc = read(FORK, 'MdeModulePkg/Include/Dsc/Asan.dsc.inc')
    cases = read(ROOT, 'scripts/bench_cases.py')

    asan_c = read(ROOT, 'uefi_asan/AsanLib/Asan.c')
    asan_h = read(ROOT, 'uefi_asan/Asan.h')
    fork_asan_c = read(FORK, 'MdeModulePkg/Library/AsanLib/Asan.c')
    fork_asan_h = read(FORK, 'MdeModulePkg/Include/Library/Asan.h')
    helper = read(FORK, 'MdePkg/Library/AsanMemoryLibRepStr/AsanHelper.c')

    missing = [n for n, t in (('SanBench.h', bench_h), ('SanBenchMemory.c', memory_c),
                              ('SanBenchDrive.c', drive_c), ('SanBenchSmm.c', smm_c),
                              ('OvmfPkgX64.dsc', plat), ('Asan.dsc.inc', inc),
                              ('bench_cases.py', cases), ('AsanLib/Asan.c', asan_c))
               if not t]
    if missing:
        print(f'SKIP: not readable here: {", ".join(missing)}')
        return 0

    # ----------------------------------------------------------------- globals
    print('global-buffer-overflow: the class the build already had')
    check('the protocol declares a global-record member',
          'SAN_BENCH_GLOBAL_RECORD' in bench_h
          and 'GlobalRecord;' in bench_h)
    check('and the driver fills that slot',
          re.search(r'SanBenchStackRecord,\s*\n\s*SanBenchGlobalRecord\s*\n\s*\};',
                    memory_c) is not None,
          'a member declared and not assigned is a NULL call through the protocol')
    target = re.search(r'^STATIC\s+UINT8\s+mGlobalRecord\s*\[\s*(\d+)\s*\]\s*;',
                       memory_c, re.M)
    check('the target is a file-scope array', target is not None,
          'a local would be the StackRecord case again and would score -asan-stack')
    check('and it is not const',
          target is not None and 'CONST UINT8  mGlobalRecord' not in memory_c
          and 'const UINT8  mGlobalRecord' not in memory_c,
          'a const array lands in .rodata, which ASan does not instrument, so the case '
          'would read as undetected on a build where globals work perfectly')
    check('the overflow is bounded',
          re.search(r'Length\s*>\s*sizeof\s*\(\s*mGlobalRecord\s*\)\s*\*\s*\d',
                    memory_c) is not None,
          "clang pads a global's redzone to the shadow granule and no further, so an "
          'unbounded length walks into the NEXT global and reports under its name')
    check('the exerciser has a case and it is in the table',
          'CaseGlobalOverflow' in drive_c
          and re.search(r'\{\s*"global-buffer-overflow",\s*CaseGlobalOverflow',
                        drive_c) is not None)
    check('the scoreboard names the class rather than accepting any report',
          re.search(r"\('global-buffer-overflow',\s*'global-buffer-overflow'", cases)
          is not None,
          "a bare 'asan' expectation would be satisfied by the stack row's report, and "
          'these two rows are the only ones whose verdicts turn on which redzone writer ran')

    print('\nand the runtime path it depends on is intact')
    check('register_global poisons the redzone, it does not only unpoison the body',
          re.search(r'register_global\s*\([^)]*\)\s*\{[^}]*PoisonGlobalRedZone',
                    nocomment(asan_c), re.S) is not None,
          'UnpoisonGlobal alone leaves nothing to detect')
    check('the global redzone magic maps to this class name',
          re.search(r'kAsanGlobalRedzoneMagic:\s*(\n\s*)?bug_descr\s*=\s*'
                    r'"global-buffer-overflow"', asan_c) is not None,
          'an unmapped magic reports a generic class and the row scores FAIL')
    check('NOTHING disables globals instrumentation',
          'asan-globals=0' not in plat and 'asan-globals=0' not in inc,
          'one flag in one BuildOptions line deletes this class with no build diagnostic '
          'and no change to any other row')

    # -------------------------------------------------------- use-after-scope
    print('\nuse-after-scope: a knob, because the recorded negative measured the prints')
    check('the knob exists and defaults off',
          re.search(r'!ifndef\s+ASAN_USE_AFTER_SCOPE', inc) is not None
          and re.search(r'DEFINE\s+ASAN_USE_AFTER_SCOPE\s*=\s*FALSE', inc) is not None,
          'on by default would make a boot regression the first symptom')
    check('both arms are present and differ only in that flag',
          re.search(r'!if\s+"\$\(ASAN_USE_AFTER_SCOPE\)"\s*==\s*"TRUE"', inc)
          is not None
          and '-fsanitize-address-use-after-scope ' in inc
          and '-fno-sanitize-address-use-after-scope ' in inc)
    check('the knob is documented with why the old verdict does not stand',
          'SerialOutput' in inc and 'scope entry' in inc,
          'without that, the next reader re-derives "it was tried and it broke"')

    hooks = ('__asan_alloca_poison', '__asan_allocas_unpoison',
             '__asan_poison_stack_memory', '__asan_unpoison_stack_memory')
    for hook in hooks:
        body = re.search(re.escape(hook) + r'\s*\([^)]*\)\s*\{(.*?)\n\}',
                         asan_c, re.S)
        check(f'{hook} does not print',
              body is not None and 'SerialOutput' not in body.group(1),
              'the compiler calls this on scope entry and exit of every instrumented '
              'block; a print here is the measurement, not a diagnostic')
    check('and the platform DSC holds no literal copy of the flag string',
          'fno-sanitize-address-use-after-scope' not in plat,
          'six sites used to carry it literally, which made the define authoritative for '
          'four of them and decorative for the rest -- toggling the knob would have '
          'changed nothing at those six')

    # ------------------------------------------------------------ smm callout
    print('\nsmm-callout: the check moved to the side that SMM already links')
    check('AsanNoteProtectedAccess is declared in the header',
          'AsanNoteProtectedAccess' in asan_h)
    check('and defined in the library',
          re.search(r'^AsanNoteProtectedAccess\s*\(', asan_c, re.M) is not None)
    check('it consults the region list and reports foreign-region',
          re.search(r'AsanNoteProtectedAccess.*?AsanProtectedRegionName.*?'
                    r'AsanReportFirmwareClass\s*\(\s*"foreign-region"',
                    asan_c, re.S) is not None)

    for kind, is_write in (('load', '0'), ('store', '1')):
        macro = re.search(r'#define DEFINE_ASAN_' + kind.upper()
                          + r'\(size\)(.*?)\n#define', asan_c, re.S)
        body = macro.group(1) if macro else ''
        check(f'the sized {kind} macro calls it',
              f'AsanNoteProtectedAccess (addr, size, {is_write}' in body,
              f'without the {kind} side, half the callout class is invisible')
        check(f'and guards it on the region count',
              re.search(r'if\s*\(\(mAsanInfo != NULL\) && '
                        r'\(mAsanInfo->AsanProtectedRegionCount != 0\)\) \{\s*\\?\s*\n'
                        r'\s*AsanNoteProtectedAccess', body) is not None,
              'unguarded, __builtin_return_address(0) is evaluated on every instrumented '
              'access -- the recorded failure is a boot that no longer reached BDS in '
              '2400s and was still enumerating ATA')
        # Not "is it mentioned" -- where. Everything before the macro's first `if`
        # runs on every instrumented access, so an ip computed there is the recorded
        # regression whatever it is later used for.
        head = body.split('if (', 1)[0] if 'if (' in body else body
        check(f'and no ip is computed before the first guard in the {kind} macro',
              '__builtin_return_address' not in head,
              'hoisting it ahead of the branch is exactly the regression above: the '
              'boot stopped reaching BDS inside 2400s and was still enumerating ATA')

    check('the SMM benchmark has a callout command',
          'SAN_BENCH_SMM_CMD_CALLOUT' in bench_h
          and 'SAN_BENCH_SMM_CMD_CALLOUT:' in smm_c
          and 'SanBenchSmmCallout' in smm_c)
    check('its fault is a direct volatile load, not CopyMem',
          re.search(r'mSanBenchSmmSink\s*=\s*\*\(volatile UINT8 \*\)\(UINTN\)'
                    r'SAN_BENCH_SMM_FOREIGN_ADDRESS', smm_c) is not None,
          'SMM modules link the UNINSTRUMENTED BaseMemoryLibRepStr, so a CopyMem here '
          'is checked by nothing and the row would FAIL for the wrong reason')
    foreign = re.search(r'#define SAN_BENCH_SMM_FOREIGN_ADDRESS\s+'
                        r'(0x[0-9A-Fa-f]+)ULL', bench_h)
    check('its target is inside a region FwSanDxe actually registers',
          foreign is not None and 0xFFC00000 <= int(foreign.group(1), 16)
          < 0xFFC00000 + 4 * 1024 * 1024,
          'an address outside every registered region is a silent pass of a check that '
          'never ran')
    check('the scoreboard names foreign-region',
          re.search(r"\('smm-callout',\s*'foreign-region'", cases) is not None)

    print('\nand the closed experiment stays closed')
    smm_sections = re.findall(
        r'^\[LibraryClasses[^\]]*\.(?:DXE_SMM_DRIVER|SMM_CORE)[^\]]*\]'
        r'(.*?)(?=^\[)', plat, re.S | re.M)
    check('no SMM LibraryClasses section maps BaseMemoryLib to the Asan instance',
          smm_sections and not any('AsanMemoryLib' in s for s in smm_sections),
          'EVAL-1 42496944636 -> 42633354713 went 282995 iterations to 66 on this one '
          'line: that library ships its own __asan_load1 and displaces the path that '
          'dedups and gates')
    check('and neither does the SanBenchSmm module override',
          re.search(r'SanBenchSmm\.inf\s*\{(.*?)\n\s*\}', plat, re.S) is not None
          and 'AsanMemoryLib' not in re.search(r'SanBenchSmm\.inf\s*\{(.*?)\n\s*\}',
                                               plat, re.S).group(1),
          'the per-module block is the other place it could come back')
    check('the memory library still has its own copy of the check, for DXE',
          'AsanProtectedRegionName' in helper if helper else True,
          'the access-path check is an addition, not a replacement: CopyMem of a large '
          'extent is one call and would otherwise be checked a granule at a time')

    print('\nthe two AsanLib copies agree, so the port ships what was tested')
    check('Asan.c is byte-identical across fork and submodule',
          asan_c == fork_asan_c if fork_asan_c else True,
          'apply_asan.py reads git show HEAD:<path> on the fork side')
    check('Asan.h too', asan_h == fork_asan_h if fork_asan_h else True)

    print(f'\n{PASSED} passed, {FAILED} failed')
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
