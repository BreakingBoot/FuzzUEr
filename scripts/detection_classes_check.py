#!/usr/bin/env python3
r"""Assert the three detection classes added on 2026-11-27 are wired end to end.

All three came out of comparing our 18-class board against the DVSH benchmark a
collaborator ran on the Simics QSP board. Two of them needed no new detection machinery
at all -- the capability was already in the tree and nothing exercised it -- and saying
which is which is the point of this file.

  global-buffer-overflow   Statically complete from the first day and still a MISS,
                           which is the whole lesson: clang instruments globals unless
                           passed -mllvm -asan-globals=0, nothing in SAN_FLAGS passes it,
                           __asan_register_globals -> register_global ->
                           PoisonGlobalRedZone writes kAsanGlobalRedzoneMagic, all four
                           report paths map that byte to this class name -- and the
                           redzone was still zero by the time the case read past it,
                           because DxeCore's CoreAddRange unpoisoned every range it
                           inserted into the memory map, including type and attribute
                           conversions over live loaded images. Globals are the only
                           class that cannot recover from that: their redzone is written
                           once at module init, while heap and stack redzones are
                           re-poisoned continuously. The unpoison now lives in
                           CoreAddRange's three callers, gated to the one conversion
                           that needs it, and the assertions below are what keeps it
                           there.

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


def c_function(text, name):
    """The braces of one C function definition, comments stripped.

    Needed because every assertion about the shadow hooks in Page.c is about WHICH
    function a call sits in. Searching the file instead would be satisfied by the call in
    the function next door, which is exactly the mistake being locked out: the unpoison
    was in CoreAddRange and had to move to its callers, and a whole-file grep cannot see
    the difference.
    """
    text = nocomment(text)
    match = re.search(r'^' + re.escape(name) + r'\s*\([^;{]*?\)\s*\{', text, re.M | re.S)
    if match is None:
        return ''
    depth, start = 0, match.end() - 1
    for index in range(start, len(text)):
        if text[index] == '{':
            depth += 1
        elif text[index] == '}':
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    return ''


def patch_hunks(patch_text, rel):
    """One file's hunks from asan.patch, as (added_lines, post_image) pairs.

    post_image is what the hunk says the file should look like at that point: its
    context and added lines in order, markers stripped. Comparing THAT against the
    fork is exact, where comparing the added lines one at a time is not -- an added
    line can be word-for-word identical to a line somewhere else in the file, and
    `MemType == EfiConventionalMemory` is, so a per-line membership test passes on a
    patch whose condition has been inverted. Measured: that mutation went undetected.
    """
    hunks, inside, added, post = [], False, None, None
    for line in patch_text.replace('\r\n', '\n').split('\n'):
        if line.startswith('diff -Naur '):
            if added is not None:
                hunks.append((added, post))
            inside, added, post = line.endswith('instrumented-edk2/' + rel), None, None
            continue
        if not inside:
            continue
        if line.startswith('--- ') or line.startswith('+++ '):
            continue
        if line.startswith('@@'):
            if added is not None:
                hunks.append((added, post))
            added, post = [], []
            continue
        if added is None:
            continue
        if line.startswith('+'):
            added.append(line[1:])
            post.append(line[1:])
        elif line.startswith(' ') or line == '':
            post.append(line[1:] if line else '')
        elif line.startswith('-'):
            added.append(None)          # a deletion; the caller must notice
    if added is not None:
        hunks.append((added, post))
    return hunks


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
    page_c = read(FORK, 'MdeModulePkg/Core/Dxe/Mem/Page.c')
    patch = read(ROOT, 'uefi_asan/asan.patch')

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

    print('\nand nothing erases the redzone after registration')
    page = c_function(page_c, 'CoreAddRange')
    convert = c_function(page_c, 'CoreConvertPagesEx')
    promote = c_function(page_c, 'PromoteMemoryResource')
    describe = c_function(page_c, 'CoreAddMemoryDescriptor')
    check('Page.c parses into the four functions these assertions are about',
          all((page, convert, promote, describe)),
          f'CoreAddRange={len(page)} CoreConvertPagesEx={len(convert)} '
          f'PromoteMemoryResource={len(promote)} CoreAddMemoryDescriptor={len(describe)}')
    # The one that matters. CoreAddRange is reached from three callers and can tell none
    # of them apart: it sees only the new type, and for an attribute change it sees the
    # type of whatever is ALREADY there. So any shadow write here runs for conversions
    # over live memory, and the only class that cannot survive that is this one.
    check('CoreAddRange touches no shadow at all',
          'UnpoisonPages' not in page and 'PoisonPages' not in page,
          'a call here runs for every memory-map insertion, including the attribute '
          'changes CoreUpdateMemoryAttributes makes over loaded images -- which is how '
          "this class came to MISS with every static precondition satisfied")
    check('and it keeps no copy of the range for one',
          'AddedStart' not in page and 'AddedEnd' not in page,
          'those locals existed only to narrow the extent of the call that used to be '
          'here; if they are back, so is the call')
    # Narrowing the extent was the FIRST fix and is now structural rather than defended:
    # a caller can only name the range it asked for, because the merge that widens Start
    # and End happens inside CoreAddRange and its callers never see the result.
    check('the conversion path unpoisons exactly once',
          convert.count('UnpoisonPages') == 1,
          f'{convert.count("UnpoisonPages")} -- a second call is a second policy')
    check('and only when the TYPE changes, never for an attribute change',
          re.search(r'if\s*\(\s*ChangingType\s*\)\s*\{\s*UnpoisonPages\s*\(',
                    convert) is not None,
          'that condition IS the fix, and both halves of it were measured. Narrower, '
          'gated to the allocation direction with MemType != EfiConventionalMemory, the '
          'CONTROL row fails: DEBUG_CLEAR_MEMORY SetMems every range converted BACK to '
          'EfiConventionalMemory, those pages are usually an unloaded image, and its '
          'globals are still registered in the shadow (run 46154940365, six reports). '
          'Wider, dropped altogether or run on an attribute change too, the '
          'global-buffer-overflow row fails: CoreUpdateMemoryAttributes runs over live '
          'loaded images and a global redzone is written once and never rewritten')
    check('and before the writers, not after them',
          0 < convert.index('UnpoisonPages') < convert.index('DEBUG_CLEAR_MEMORY')
          and convert.index('UnpoisonPages') < convert.index('CoreAddRange'),
          'DEBUG_CLEAR_MEMORY writes the range being freed and CoreAddRange SetMems the '
          'page at address 0; unpoisoning after either is unpoisoning after the report. '
          'Ahead of both also covers the freed-page-guard path, which skips CoreAddRange '
          'and still clears the memory')
    check('and over the sub-range the loop is converting, not the whole request',
          'UnpoisonPages (Start, EFI_SIZE_TO_PAGES (RangeEnd - Start + 1))' in convert,
          'CoreConvertPagesEx walks one memory-map descriptor per iteration; End would '
          'unpoison past the descriptor it just split')
    # The two callers that are genuinely adding memory still have to clear it, or
    # everything allocated out of them reports against whatever PEI left in the shadow.
    check('the caller that adds memory the map already owns still unpoisons it',
          describe.count('UnpoisonPages') == 1,
          f'{describe.count("UnpoisonPages")} -- CoreAddMemoryDescriptor describes '
          f'non-conventional ranges from the memory-allocation HOBs, which are already '
          f'owned and so are never cleared by an allocation later, and it is the only '
          f'thing that clears what PEI left in the shadow')
    # PromoteMemoryResource is the one caller with NO hook, and that is load-bearing
    # twice over. It only ever adds EfiConventionalMemory -- memory becoming free, whose
    # shadow the allocation conversion clears before anyone can touch it -- so a hook
    # there is dead work. And every hook is an edit the PORT has to carry to the edk2
    # versions we do not fork: upstream wrapped this function's
    # CoreGetMemorySpaceDescriptor call in an if (!EFI_ERROR (...)) between the port base
    # and edk2-stable202608, our edit landed in the same region, and apply_asan.py's
    # `git apply --3way` left a conflict its resolver would not take. Run 46523533661
    # stopped at "conflicts REMAINING 1" and never built the firmware.
    check('and PromoteMemoryResource has no hook, which the port cannot carry',
          'UnpoisonPages' not in promote and 'PoisonPages' not in promote,
          'upstream keeps editing that function, so an edit of ours there conflicts on '
          'every release that moved; the pages are free anyway and the allocation '
          'conversion clears them')
    check('and the free paths still poison, so there is a use-after-free to find',
          c_function(page_c, 'CoreInternalFreePages').count('PoisonPages') == 1
          and c_function(page_c, 'CoreFreePoolPages').count('PoisonPages') == 1,
          'the allocation-only gate above is correct BECAUSE these re-poison; drop them '
          'and freed pages keep the shadow of whatever was last in them')

    print('\nand the port carries it, which is where the first extent fix died')
    hunks = patch_hunks(patch, 'MdeModulePkg/Core/Dxe/Mem/Page.c')
    added = [line for a, _p in hunks for line in a]
    # Counted by HOOK, not by hunk. A hunk count is a magic number that has to be edited
    # every time a comment moves; what has to hold is that the patch carries every shadow
    # call the fork has, because the patch is the only route those calls take to any edk2
    # version we do not fork.
    def hooks(text):
        stripped = nocomment(text)
        return (len(re.findall(r'\bUnpoisonPages\s*\(', stripped)),
                len(re.findall(r'\bPoisonPages\s*\(', stripped)))

    check('asan.patch has hunks for the DXE core Page.c',
          len(hunks) >= 5 and len(added) > 20,
          f'{len(hunks)} hunk(s), {len(added)} added line(s) -- this is the only route '
          f'the hooks take to any edk2 version other than the fork')
    check('and it adds exactly the shadow calls the fork has, no more and no fewer',
          hooks('\n'.join(l for l in added if l)) == hooks(page_c) == (2, 2),
          f'patch={hooks(chr(10).join(l for l in added if l))} fork={hooks(page_c)} '
          f'-- expected 2 UnpoisonPages (CoreAddMemoryDescriptor, CoreConvertPagesEx) '
          f'and 2 PoisonPages (CoreInternalFreePages, CoreFreePoolPages); a hook in the '
          f'fork and not the patch is the drift that shipped the extent fix to nobody '
          f'for a week')
    check('and it only adds to that file, which is what makes the next check exact',
          None not in added,
          'a deletion means the fork is no longer the patch applied to pristine '
          'upstream, so comparing post-images is the wrong invariant and this check '
          'needs rewriting rather than relaxing')
    # The extent fix lived in the fork for a week and never reached asan.patch, so every
    # tree instrumented by apply_asan.py kept blanking 31 MB per AddRange. Nothing said
    # so, because the fork is what CI builds and nothing compares the two.
    page_raw = page_c.replace('\r\n', '\n')
    adrift = [i for i, (_a, post) in enumerate(hunks)
              if '\n'.join(post).rstrip() not in page_raw]
    check('and every hunk matches the fork line for line, so the two cannot drift',
          not adrift,
          f'hunk(s) {adrift} do not appear in the fork as written -- the fork is what '
          f'CI builds and the patch is what every other version gets'
          if adrift else '')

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
