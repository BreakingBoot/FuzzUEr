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


def dvsh_board():
    """DVSH_CASES as the board itself defines it.

    Imported rather than parsed. Every other assertion in this file reads source text,
    which is right for "the DSC has both arms" -- but a ROW COUNT asked of a regex is
    how the vacuous one below went unnoticed, and the board is plain data in a plain
    module with nothing to run at import.
    """
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import bench_cases
    return bench_cases.DVSH_CASES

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

    print('\nthe vendored DVSH board measures DVSH and not itself')
    dvsh_c = read('eval_source/edk2/MdeModulePkg/Universal/DvshSmm/DvshSmm.c')
    dvsh_h = read('eval_source/edk2/MdeModulePkg/Include/Guid/DvshSmiCommunication.h')
    drive_c = read('eval_source/edk2/MdeModulePkg/Application/SanBenchDrive/SanBenchDrive.c')
    asan_inc = read('eval_source/edk2/MdeModulePkg/Include/Dsc/Asan.dsc.inc')

    # The compatibility surface. Their gen_seeds.py packs the request as "<IIQQII" plus
    # DVSH_MAX_DATA_BYTES, and writes one seed per command id read out of this very
    # header. Reorder a field or resize Data and their seeds still apply cleanly and
    # trigger different commands -- which is the one failure here that produces a full
    # green board describing nothing.
    check('the vendored request layout is still Command, Status, Address, Value, Size, '
          'Index, Data',
          re.search(r'typedef struct \{\s*UINT32\s+Command;\s*UINT32\s+Status;\s*'
                    r'UINT64\s+Address;\s*UINT64\s+Value;\s*UINT32\s+Size;\s*'
                    r'UINT32\s+Index;\s*UINT8\s+Data\[DVSH_MAX_DATA_BYTES\];\s*\}'
                    r'\s*DVSH_SMI_REQUEST;', dvsh_h) is not None,
          'upstream gen_seeds.py packs <IIQQII + 256 bytes against this declaration')
    check('and Data is still 256 bytes',
          re.search(r'#define DVSH_MAX_DATA_BYTES\s+256', dvsh_h) is not None)

    # One set of commands, named in three places.
    commands = {n for n, _ in re.findall(r'DvshCmd(\w+)\s*=\s*(0x[0-9A-Fa-f]+)', dvsh_h)
                if not n.startswith('Reserved')}
    drive_rows = re.findall(r'\{ "(dvsh-[a-z0-9-]+)",\s*DvshCmd(\w+),', drive_c)
    check('the exerciser has a row for every command in the header',
          {c for _, c in drive_rows} == commands,
          'missing: %s' % sorted(commands - {c for _, c in drive_rows}))
    bench = read('scripts/bench_cases.py')
    board = re.findall(r"^\s*\('(dvsh-[a-z0-9-]+)',", bench, re.M)
    check('and the scoreboard has a row for every row the exerciser can run',
          set(board) == {n for n, _ in drive_rows},
          'a command with no scoreboard row is a command nobody reads the result of')
    check('with no duplicate names in it', len(board) == len(set(board)))

    # The self-scoring guard. DVSH's markers carry the class name in their text and
    # REPORT matches bare class names, so without the prefix every DVSH row scores
    # itself off its own "SURVIVED use-after-free" line.
    check("'[DVSH]' is in the narration filter",
          re.search(r"NARRATION = \([^)]*'\[DVSH\]'", bench, re.S) is not None,
          'the one bug here that turns the whole board green and means nothing')
    check('and the handler really does print the class name in its markers',
          'SURVIVED %a cmd=' in dvsh_c or 'SURVIVED " Name "' in dvsh_c,
          'if upstream stops doing this the guard above is merely harmless')

    # Every scored DVSH row is attributed to DvshSmm, which is stricter than CASES is
    # with itself. The double free is the one exception and it is the same exception
    # smm-double-free takes: the allocator reports it and carries no ip.
    # Counted from the imported board, not matched out of the source. The regex that
    # used to stand here -- ('dvsh-...',\s*(?!None) -- matched all fifty rows, because
    # \s* can consume nothing and the lookahead then only has to see a space. So the
    # ">= 15" below it was vacuous from the day it was written: a board where every
    # single row had been parked would still have passed it. A parked row is defined by
    # its THIRD element, which is the one a reader of DVSH_CASES sees as the reason
    # column, so count that.
    scored = [row[0] for row in dvsh_board() if row[2] is None]
    check('the attribution exemption list is exactly the double free',
          re.search(r"DVSH_OWN_CODE_EXEMPT = \{'dvsh-double-free'\}", bench) is not None,
          'an unattributed row credits the class to whichever image happened to report')
    # Exactly, not at least. The header above DVSH_CASES states the split in words
    # ("Fifteen rows are scored ... the other thirty-five"), and a >= bound let the prose
    # disagree with the board for as long as nobody re-read it.
    # Nobody reads a row tuple to find out how big the board is; they read that sentence,
    # and then quote it. Pinning the number is what keeps the two from drifting again.
    check('fifteen rows are scored, as the header says', len(scored) == 15,
          'a board of nothing but parked rows is not a measurement, and a header that '
          'disagrees with the board is the number that gets quoted')
    words = re.search(r'# (\w+) rows are scored', bench)
    check('and the header says it in words too',
          words is not None and words.group(1) == 'Fifteen',
          'the prose is the version that leaves this file')
    # The --dvsh help string is a THIRD copy of the same number, and it is the one a
    # user reads. It said 17 while the header said 16 and the board said 16, because the
    # assertion above pinned the header and nothing pinned this. Pin every copy or the
    # unpinned one becomes the wrong one.
    helped = re.search(r'50 more boots, (\d+) of ', bench)
    check('the --dvsh help string agrees with the board',
          helped is not None and int(helped.group(1)) == len(scored),
          'the help text is what a user reads and it drifted once already')
    pipeline_src = read('scripts/fuzz_edk2.py')
    prose = re.search(r'because (\w+) of them are scored and (\w+) are\n', pipeline_src)
    check('and so does the pipeline comment that explains why it cannot gate',
          prose is not None and prose.group(1) == 'fifteen' and prose.group(2) == 'five',
          'that comment is the argument for the board being report-only')

    # The handler must not link the asserting pool wrapper. Its SMM FreePool ends in
    # ASSERT_EFI_ERROR, DVSH frees twice on purpose, and a CpuDeadLoop inside an SMI
    # takes the guest -- upstream escapes that by hooking CpuDeadLoop to signal TSFFS
    # and we have no such escape.
    dvsh_inf = read('eval_source/edk2/MdeModulePkg/Universal/DvshSmm/DvshSmm.inf')
    # Over the section's ENTRIES, not the file: this INF explains at length why it does
    # not list the library, and an earlier spelling of this check failed on its own
    # explanation. nocomment() strips C comments; an INF comments with '#'.
    lib_entries = [ln.strip() for ln in
                   re.search(r'^\[LibraryClasses\](.*?)(?=^\[)', dvsh_inf, re.S | re.M)
                   .group(1).splitlines()
                   if ln.strip() and not ln.strip().startswith('#')]
    check('DvshSmm does not link MemoryAllocationLib',
          'MemoryAllocationLib' not in lib_entries,
          "upstream's INF does list it; on this platform that hangs the double-free row")
    check('and the vendored source calls gSmst for pool instead',
          'gSmst->SmmAllocatePool' in dvsh_c and 'gSmst->SmmFreePool' in dvsh_c)
    check('with no bare AllocatePool or FreePool left in it',
          not re.search(r'(?<![A-Za-z_>])(?:Allocate|Free)Pool \(', nocomment(dvsh_c)))

    # The five UBSan checks with no reporter. A missing one is a link failure, which is
    # loud -- but the list going stale the other way silently turns off a check we could
    # have scored.
    reporters = set(re.findall(r'__ubsan_handle_([a-z0-9_]+)', asan_c))
    for flag, symbol in [('bool', 'load_invalid_value'),
                         ('nonnull-attribute', 'nonnull_arg'),
                         ('returns-nonnull-attribute', 'nonnull_return_v1'),
                         ('builtin', 'invalid_builtin'),
                         ('vla-bound', 'vla_bound_not_positive')]:
        check(f'{flag} is off because AsanLib has no __ubsan_handle_{symbol}',
              symbol not in reporters and flag in asan_inc,
              'write the reporter and take the flag out, in that order')
    check('and builtin_unreachable, which we DO have, is not switched off with them',
          'builtin_unreachable' in reporters
          and not re.search(r'-fno-sanitize=[a-z,-]*\bunreachable\b', asan_inc),
          'turning off a check we can report is a row lost for nothing')

    # One knob per run. The stack arm is an open question, not a default.
    check('DVSH_SMM_STACK defaults FALSE',
          re.search(r'DEFINE DVSH_SMM_STACK = FALSE', asan_inc) is not None,
          'the compiler writes frame redzones inline and this module runs on the SMM stack')
    check('and the DSC has both arms of it',
          plat.count('DVSH_NO_UBSAN_HANDLERS') == 2
          and '"$(DVSH_SMM_STACK)" == "TRUE"' in plat,
          'one arm means the knob does nothing in the other direction')
    check('DvshSmm is behind SAN_BENCH in the DSC and the FDF',
          re.search(r'!ifdef SAN_BENCH(?:(?!!endif).)*DvshSmm\.inf', plat, re.S)
          is not None
          and re.search(r'!ifdef \$\(SAN_BENCH\)(?:(?!!endif).)*DvshSmm\.inf',
                        read('eval_source/edk2/OvmfPkg/OvmfPkgX64.fdf'), re.S) is not None,
          'fifty deliberate bugs must not be reachable in a build that did not ask')

    # Report-only has to survive the board overrunning, not just the board disagreeing.
    # `sh` is subprocess.run, so its timeout raises, and the first DVSH run overran: the
    # fifty boots want about eighty minutes on top of the build and the gating board.
    # Unguarded, that raise leaves the detects stage -- so the one thing the pipeline
    # promises about these rows, that they cannot fail a gate, was false exactly when it
    # mattered. Checked against the source because there is no cheap way to run it.
    pipeline = read('scripts/fuzz_edk2.py')
    dvsh_block = re.search(r'if args\.dvsh:(?:(?!\n        verdict =).)*', pipeline, re.S)
    check('the DVSH board cannot raise out of the detects stage',
          dvsh_block is not None
          and 'try:' in dvsh_block.group(0)
          and 'except subprocess.TimeoutExpired' in dvsh_block.group(0)
          and 'except Exception' in dvsh_block.group(0),
          'a timeout here fails the stage these rows are explicitly not allowed to gate')
    check('and a truncated board still says how many rows it measured',
          dvsh_block is not None and 'dvsh_rows_written' in dvsh_block.group(0),
          '"reached no verdict" reads as "nothing ran"; the first run measured 42 of 50')

    print('\n--test puts the ground truth in the fuzzed image and gates on finding it')
    board = dvsh_board()
    scored_names = {row[0] for row in board if row[2] is None}

    # The floor, which is the fix for "N of N is true at 0 of 0". Derived from CASES
    # rather than written down, and asserted here against what tally() makes of a board
    # where everything detected -- so the two cannot drift apart quietly, which is the
    # whole reason expected_scored is computed instead of being the literals 12 and 18.
    import bench_cases as bench
    def all_detected(verdict_for_smm):
        return {case: {'verdict': 'PASS' if not case.startswith('smm-')
                       else verdict_for_smm,
                       'reports': []}
                for case, _e, _u in bench.CASES
                if case not in bench.ALWAYS_EXEMPT
                and case not in bench.BUILD_GATED_EXEMPT} | {
            case: {'verdict': 'N/A', 'reports': []}
            for case, _e, _u in bench.CASES
            if case in bench.ALWAYS_EXEMPT or case in bench.BUILD_GATED_EXEMPT}
    for smm, label in ((False, 'a DXE-only board'), (True, 'an SMM board')):
        _d, scored_by_tally, _x = bench.tally(
            all_detected('PASS' if smm else 'NO SMM'), bench.CASES)
        want = bench.expected_scored(smm=smm)
        check(f'{label}: expected_scored agrees with tally ({want})',
              want == scored_by_tally, f'{want} vs {scored_by_tally}')

    check('the grader refuses a denominator below that floor',
          'expected_scored(smm=args.smm)' in pipeline_src
          and 'rows left the denominator rather than' in pipeline_src,
          '"N of N" passes at "0 of 0", which is how a board that never built scored green')
    check('and an unparseable verdict line is a WARN, not a pass',
          'if not found:' in pipeline_src
          and 'does not parse' in pipeline_src,
          'it read "if found and ..." so a line the regex missed was a silent pass')

    # --test is only honest if it reaches the FUZZED image. --dvsh alone scores the probe
    # build, which this pipeline always gives SAN_BENCH -- so on a consumer's tree the
    # handler was graded in a firmware nobody fuzzes.
    for implied, why in (('args.bench = True', 'the ground truth must be in the fuzzed image'),
                         ('args.dvsh = True', 'the DVSH board is what it grades'),
                         ('args.smm = True', 'every DVSH row is an SMI')):
        check(f'--test implies {implied.split()[0].split(".")[1]}',
              re.search(r'if args\.test:(?:(?!\n    [a-z#]).)*?'
                        + re.escape(implied), pipeline_src, re.S) is not None, why)

    baseline_path = 'scripts/dvsh_baseline.json'
    check('a recorded baseline exists', os.path.isfile(baseline_path),
          'the gate grades against it; without one --test can only report')
    if os.path.isfile(baseline_path):
        import json
        base = json.loads(read(baseline_path))
        check('it names the run it was recorded from',
              bool(base.get('recorded_from_run')),
              'a baseline nobody can trace to a run is a wish')
        missing = sorted(scored_names - set(base.get('rows', {})))
        check('and it has an entry for every scored row', not missing,
              f'no expectation for {missing[:4]}')
        check('its own count agrees with the board',
              base.get('scored') == len(scored_names),
              f'{base.get("scored")} vs {len(scored_names)}')
        # The baseline is generated, so it must be reproducible from the board. A
        # hand-edited one is the failure this whole mechanism is supposed to prevent.
        recorded_pass = {n for n, v in base.get('rows', {}).items() if v == 'PASS'}
        check('and every row it records as PASS is one the board scores or parks',
              recorded_pass <= {row[0] for row in board},
              'a baseline row that is not on the board cannot be graded')
        # The board is configuration-dependent, so a baseline with no configuration on it
        # cannot be graded against safely. Measured: the same logs score 10 of 15 with no
        # knobs and 14 of 15 with DVSH_SMM_STACK=TRUE, so a baseline recorded from the
        # second and compared against the first finds four regressions in a run where
        # nothing regressed -- and the gate's own improvement message asks for exactly
        # that re-record.
        check('it records the build it was recorded from',
              'build_knobs' in base,
              'without it the gate compares two configurations and calls the '
              'difference a regression')

    gate = re.search(r'def dvsh_gate\(out, knobs\):.*?\n(?=def )',
                     pipeline_src, re.S)
    check('the gate fails on a regression and nothing else',
          gate is not None and gate.group(0).count('return False') == 1
          and 'stopped being detected' in gate.group(0),
          'an improvement that turns CI red teaches people to widen the gate')
    check('and it cannot fail the stage by failing itself',
          gate is not None and 'except Exception as exc' in gate.group(0)
          and 'DVSH gate skipped' in gate.group(0),
          'a grader that cannot read its inputs has not found a regression')
    # The invariant, not the keyword. The check above passed while a missing log
    # directory still killed the pipeline: score() called sys.exit, SystemExit derives
    # from BaseException, and `except Exception` does not catch it -- so the text was
    # there and the protection was not. Assert that the functions the gate calls have no
    # way to exit the process, which is the thing that was actually wrong.
    recorder_src = read('scripts/record_dvsh_baseline.py')
    import ast as _ast
    tree = _ast.parse(recorder_src)
    offenders = []
    for node in tree.body:
        if not isinstance(node, _ast.FunctionDef) or node.name not in ('score', 'compare'):
            continue
        for inner in _ast.walk(node):
            if (isinstance(inner, _ast.Call)
                    and isinstance(inner.func, _ast.Attribute)
                    and inner.func.attr == 'exit'):
                offenders.append(f'{node.name}:{inner.lineno}')
    check('the library functions the gate calls never exit the process', not offenders,
          f'sys.exit in {offenders} walks through "except Exception" as SystemExit')
    check('and the no-board case is a normal exception the gate can catch',
          'class NoBoard(Exception)' in recorder_src
          and 'raise NoBoard(' in recorder_src,
          'the ordinary case -- a run with no DVSH board -- must not be fatal')
    check('an unrecorded scored row is reported rather than passed on silence',
          gate is not None and 'have no baseline entry' in gate.group(0),
          'adding a row must not buy a green gate')
    check('a baseline from another build is report-only, not a verdict',
          gate is not None and "baseline.get('build_knobs')" in gate.group(0)
          and 'report-only' in gate.group(0),
          'DVSH_SMM_STACK=TRUE moves four rows, so a cross-configuration compare '
          'reports regressions that did not happen')
    check('and the run passes its own build knobs to the gate',
          re.search(r'dvsh_gate\(\s*out,\s*\x27 \x27\.join\('
                    r'f\x27\{extra_defines\}\{extra_pcds\}\x27\.split\(\)\)',
                    pipeline_src) is not None,
          'a gate that cannot see the configuration cannot compare it')

    print('\nthe two AsanLib copies agree, so the port ships what was tested')
    check('Asan.c is byte-identical across fork and submodule',
          asan_c == fork_asan_c if fork_asan_c else True,
          'apply_asan.py reads git show HEAD:<path> on the fork side')
    check('Asan.h too', asan_h == fork_asan_h if fork_asan_h else True)

    print(f'\n{PASSED} passed, {FAILED} failed')
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
