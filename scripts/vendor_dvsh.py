#!/usr/bin/env python3
"""Vendor Wenzel/tsffs DvshSmi.c into this tree as MdeModulePkg/Universal/DvshSmm.

Every edit is listed in DELTAS and applied by exact string replacement, so a re-merge
against a newer upstream is: re-run this, and any delta whose anchor has moved fails
loudly instead of being silently dropped.
"""
import sys, pathlib

src = pathlib.Path(sys.argv[1]) / 'DamnVulnerableSmmPkg/DvshSmi/DvshSmi.c'
dst = pathlib.Path(sys.argv[2])
text = src.read_text()

BANNER = '''/** @file
  Damn Vulnerable SMI Handler (DVSH), vendored as a second SMM ground-truth source.

  VENDORED, not written here. Upstream is Wenzel/tsffs, branch
  tutorial-dvsh-fuzzuer-asan, examples/tutorials/edk2-smm-dvsh, at
  DamnVulnerableSmmPkg/DvshSmi/DvshSmi.c. Produced by scripts/vendor_dvsh.py, which
  applies a fixed list of deltas by exact string match -- so re-vendoring a newer
  upstream either reproduces this file or fails on the delta whose anchor moved. Do not
  hand-edit: edit the delta list.

  Why a second source when SanBenchSmm already exists. SanBenchSmm was written against
  our own detectors and shares their blind spots by construction: it is six commands,
  every one of them a heap case, and its two use-after-free rows currently report from
  the SAME ip. DVSH is 50 commands written by someone else, and it is a GRID -- heap,
  stack and global x read, write x overflow, underflow x one byte, huge offset -- which
  makes the axes separable. Rows our own benchmark cannot state, and this one can:

    * stack and global faults raised from inside SMRAM. Ours has neither.
    * the one-byte direction. A huge offset leaves the page and faults in hardware, so
      it proves nothing about a sanitizer; one byte past a 16-byte object is visible to
      the shadow and to nothing else. DVSH scores both and labels which is which.
    * underflow as its own axis rather than as a spelling of overflow.
    * the UBSan family, against the __ubsan_handle_* reporters AsanLib has carried all
      along with no module in any of our builds compiled to call them.

  What is deliberately NOT changed: the wire protocol. See the vendored header's banner
  -- their gen_seeds.py seeds have to replay here unchanged or the two pipelines stop
  being comparable, which is the whole point of taking their handler instead of writing
  a thirteenth case of our own.

  Built only under SAN_BENCH. Never ship this.

  Copyright (C) 2024 Intel Corporation
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
'''

DELTAS = []

def delta(why, old, new):
    DELTAS.append((why, old, new))

# 1. Our banner replaces theirs. Their doc comment describes the TSFFS tutorial's build.
delta('banner', text[:text.index('**/') + 4], BANNER.rstrip('\n'))

# 2. Pool calls must not go through MemoryAllocationLib.
#    Its SMM FreePool ends in ASSERT_EFI_ERROR, and with PcdDebugPropertyMask at 0x2F
#    that is a CpuDeadLoop -- inside an SMI, which never returns to the guest. DVSH's
#    double-free arm makes the second free FAIL on purpose, so on this platform the
#    vendored file as-written hangs the machine on that one command. Upstream does not
#    hit it because their edk2-harness-assert.patch hooks CpuDeadLoop/CpuBreakpoint to
#    signal TSFFS, turning the deadloop into a reported stop; we have no such escape, so
#    we call gSmst directly instead. This is the same decision SanBenchSmm.inf already
#    records in its [LibraryClasses], for the same reason.
delta('drop MemoryAllocationLib',
      '#include <Library/MemoryAllocationLib.h>\n', '')
delta('pool: alloc', 'Heap = AllocatePool (16);', 'Heap = DvshSmmAllocate (16);')
delta('pool: free',  'FreePool (Heap);',           'DvshSmmFree (Heap);')

# 3. One serial transport. Theirs writes markers through SerialPortLib while our reports
#    arrive through AsanLib's SerialOutput. Both reach the same 16550, but the scorer
#    interleaves a case's narration with its report on ONE stream to attribute it, and
#    which SerialPortLib instance a DXE_SMM_DRIVER resolves is a platform question we do
#    not need an answer to. The marker TEXT is left byte-identical (still AsciiVSPrint
#    into a stack buffer, no allocation) so a DVSH log from either pipeline reads the
#    same and their report.py can parse ours.
delta('drop SerialPortLib', '#include <Library/SerialPortLib.h>\n', '')
delta('serial transport',
      '  SerialPortWrite ((UINT8 *) Buffer, Length);',
      '  SerialOutput (Buffer);')

# 4. The handler GUID. Upstream gets storage from AutoGen via an INF [Guids] PRODUCES
#    entry; we define it locally, which is what SanBenchSmm.c does and what
#    scripts/discover_smi.py needs to find the handler by its registration call site.
delta('guid storage',
      'STATIC UINT8  mDvshGlobalBuffer[16];',
      'EFI_GUID  gDvshSmiHandlerGuid = DVSH_SMI_HANDLER_GUID;\n\n'
      'STATIC UINT8  mDvshGlobalBuffer[16];')

# 5. Publish this image's base and size, so a report's ip can be attributed to DvshSmm's
#    own code. bench_cases.py refuses to credit an SMM row whose ip falls outside the
#    module that was supposed to raise it -- an ASan report names no module, and a
#    heap-buffer-overflow raised by a memory wrapper linked into the image is a result we
#    already had. Same prefix shape as SanBenchSmm's.
delta('entry: publish image',
      '  mDvshBootServices = SystemTable->BootServices;\n',
      '  mDvshBootServices = SystemTable->BootServices;\n\n'
      '  DvshPublishImage (ImageHandle);\n')

HELPERS = '''
//
// SMM pool through gSmst, never MemoryAllocationLib -- see the banner's delta 2. A NULL
// return is handled at every call site the same way upstream handles AllocatePool's.
//
STATIC
VOID *
DvshSmmAllocate (
  IN UINTN  Size
  )
{
  VOID  *Buffer;

  Buffer = NULL;
  if (EFI_ERROR (gSmst->SmmAllocatePool (EfiRuntimeServicesData, Size, &Buffer))) {
    return NULL;
  }

  return Buffer;
}

//
// The return value is dropped on purpose: DVSH's double-free arm frees twice and the
// second call is expected to fail. Checking it here would turn the bug under test into
// an early return and the row would measure nothing.
//
STATIC
VOID
DvshSmmFree (
  IN VOID  *Buffer
  )
{
  gSmst->SmmFreePool (Buffer);
}

/**
  Print this image's base and size on the report wire.

  Attribution, not narration: without the range, bench_cases.py scores a DVSH row NO MAP
  rather than crediting its class, which is the honest answer when a report cannot be
  tied to the code that was asked to raise it.
**/
STATIC
VOID
DvshPublishImage (
  IN EFI_HANDLE  ImageHandle
  )
{
  EFI_STATUS                 Status;
  EFI_LOADED_IMAGE_PROTOCOL  *Image;

  Image  = NULL;
  if (mDvshBootServices == NULL) {
    return;
  }

  //
  // Through the stashed pointer, not gBS: upstream deliberately links no
  // UefiBootServicesTableLib and there is no reason for this file to be the one that
  // adds it. Called from the entry point, one line after the stash, while Boot Services
  // is still live.
  //
  Status = mDvshBootServices->HandleProtocol (
                                ImageHandle,
                                &gEfiLoadedImageProtocolGuid,
                                (VOID **)&Image
                                );
  if (EFI_ERROR (Status) || (Image == NULL)) {
    DvshLog ("[DVSH] no loaded image protocol, reports cannot be attributed\\n");
    return;
  }

  DvshLog (
    "[DVSH] image base=0x%016lx size=0x%016lx\\n",
    (UINT64)(UINTN)Image->ImageBase,
    (UINT64)(UINTN)Image->ImageSize
    );
}
'''

for why, old, new in DELTAS:
    if old not in text:
        sys.exit(f'delta {why!r}: anchor not found -- upstream moved, fix the delta list')
    text = text.replace(old, new)

# Includes we add: Asan.h for SerialOutput, LoadedImage for the attribution range.
text = text.replace(
    '#include <Library/BaseMemoryLib.h>',
    '#include <Library/Asan.h>\n#include <Library/BaseMemoryLib.h>')
text = text.replace(
    '#include <Guid/DvshSmiCommunication.h>',
    '#include <Protocol/LoadedImage.h>\n\n#include <Guid/DvshSmiCommunication.h>')

# Helpers go in just above the first user of DvshSmmAllocate, which is the heap grid.
anchor = 'STATIC\nVOID\nDvshHeapGridDispatch ('
if anchor not in text:
    sys.exit('helper anchor not found')
text = text.replace(anchor, HELPERS.lstrip('\n') + '\n' + anchor, 1)

dst.parent.mkdir(parents=True, exist_ok=True)
dst.write_bytes(text.replace('\r\n', '\n').replace('\n', '\r\n').encode())
print(f'wrote {dst} ({len(text.splitlines())} lines, {len(DELTAS)} deltas applied)')
