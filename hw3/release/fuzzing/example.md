# Vulnerability 1

The first unique crash found by AFL is `id:000000,sig:06,src:000000,op:flip4,pos:4`. The corresponding output from AddressSanitizer (ASAN) is as follows:

```
Invalid version!
AddressSanitizer:DEADLYSIGNAL
=================================================================
==714519==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000010 (pc 0x7fca99136ae3 bp 0x7ffd7b9ce380 sp 0x7ffd7b9ce2e8 T0)
==714519==The signal is caused by a WRITE memory access.
==714519==Hint: address points to the zero page.
    #0 0x7fca99136ae3  (/lib/x86_64-linux-gnu/libc.so.6+0xc4ae3)
    #1 0x4031ce in bug_func /home/hello_world.c:50
    #2 0x402497 in main /home/hello_world.c:120
    #3 0x7fca9909bd8f in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58
    #4 0x7fca9909be3f in __libc_start_main_impl ../csu/libc-start.c:392
    #5 0x401494 in _start (/home/hello_world_ASAN+0xdeadbeef)

AddressSanitizer can not provide additional info.
SUMMARY: AddressSanitizer: SEGV (/lib/x86_64-linux-gnu/libc.so.6+0xc4ae3)
==714519==ABORTING
```

According to the ASAN output, the vulnerability appears to originate from the following line of code in the `bug_func` function:

```c
#line 50
    memcpy(bug_varA, (void const *)(((bug_varB + 4) + 4) + 4), 205);
```

In this line, `bug_varA` is the destination pointer and `bug_varB` is the source pointer for the `memcpy` operation. Since the crash is caused by an invalid memory write, it is likely that the `memcpy` function attempts to either read from or write to an invalid memory region.

# Vulnerability 2

The second unique crash found by AFL is `id:000001,sig:06,src:000007,op:havoc,rep:4`. The corresponding output from AddressSanitizer (ASAN) is as follows:

```
=================================================================
==2405371==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x619000004b86 at pc 0x7fe3a82162c3 bp 0x7ffd0a11acc0 sp 0x7ffd0a11a468
WRITE of size 16 at 0x619000004b86 thread T0
    #0 0x7fe3a82162c2 in __interceptor_memcpy ../../../../src/libsanitizer/sanitizer_common/sanitizer_common_interceptors.inc:827
    #1 0x557fe4d32915 in x9ATN2pKoONc27CeU3663z6K5Yw804Gm /home/hello_world.c:5173
    #2 0x557fe4d30c1b in main /home/hello_world.c:5255
    #3 0x7fe3a7fdcd8f in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58
    #4 0x7fe3a7fdce3f in __libc_start_main_impl ../csu/libc-start.c:392
    #5 0x557fe4d2f564 in _start (/home/hello_world_ASAN+0x2564)

Address 0x619000004b86 is a wild pointer.
SUMMARY: AddressSanitizer: heap-buffer-overflow ../../../../src/libsanitizer/sanitizer_common/sanitizer_common_interceptors.inc:827 in __interceptor_memcpy
Shadow bytes around the buggy address:
  0x0c327fff8920: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff8930: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff8940: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff8950: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff8960: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
=>0x0c327fff8970:[fa]fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff8980: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff8990: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff89a0: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff89b0: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
  0x0c327fff89c0: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
Shadow byte legend (one shadow byte represents 8 application bytes):
  Addressable:           00
  Partially addressable: 01 02 03 04 05 06 07
  Heap left redzone:       fa
  Freed heap region:       fd
  Stack left redzone:      f1
  Stack mid redzone:       f2
  Stack right redzone:     f3
  Stack after return:      f5
  Stack use after scope:   f8
  Global redzone:          f9
  Global init order:       f6
  Poisoned by user:        f7
  Container overflow:      fc
  Array cookie:            ac
  Intra object redzone:    bb
  ASan internal:           fe
  Left alloca redzone:     ca
  Right alloca redzone:    cb
  Shadow gap:              cc
==2405371==ABORTING
```

<TODO_analysis_of_this_bug>

# Vulnerability 3

<TODO_your_analysis_and_asan_or_gdb_output_here>