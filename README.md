# Virtuailor

An IDAPython tool that reconstructs C++ vtables while the program runs. It places a conditional breakpoint on every virtual call it can find, and each time one is hit it reads the real vtable from memory and adds what it learned to the database.

This is a fork of [0xgalz/Virtuailor](https://github.com/0xgalz/Virtuailor) by Gal Zaban, ported to IDA 9.5. For IDA 7.x, use the original.

## What it adds to the database

* A structure for each vtable, with one member per virtual function
* Names for vtables and virtual functions that don't have one
* The structure's member in the disassembly of the call: `call [rax+vtable_16_struct.vfunc_624]`
* An xref from the call to every function it reached
* A comment on the structure's member, listing the calls that used it

## Requirements

* IDA 9.5 with Python 3
* A debugger that can run the target, local or remote
* An Intel x86, Intel x64 or AArch64 binary

## Usage

1. Optional, but recommended: take a database snapshot (Ctrl+Shift+T).
2. Choose File -> Script file... and open `Main.py`.
3. Choose the address range. To target the whole binary, leave both addresses as they are and press OK.
4. Start the program with IDA's debugger and use the features you want to understand. Only calls that actually run are resolved.

The breakpoints don't stop the program. They are saved in the database and work without Virtuailor installed. To remove them, delete them from IDA's breakpoint list.

For AArch64, you can debug through a remote GDB server.

This recording is from the original version, so its dialog looks a little different:

![How to use](Images/howto.gif)

## Which calls it finds

| Code | Where the breakpoint goes |
| --- | --- |
| `call [rax+18h]` | The call |
| `call rdx`, `BLR X8` | The instruction that loads the function's address from the vtable |
| `jmp [rax+10h]`, `jmp rax`, `BR X8` (virtual tail calls) | The same as for calls |
| `call` or `jmp cs:__guard_dispatch_icall_fptr` (x64 Control Flow Guard) | The instruction that loads the function's address into `rax` |

Switch jump tables are skipped. So are function pointers that aren't in a vtable: a table is ignored if it is in writable memory outside the binary, such as the heap or the stack, or if an entry up to the called one is neither code nor null.

## Output

### Vtable structures

The functions are read from memory, starting at the vtable's address. The structure ends at the first entry that isn't code, or where another vtable starts.

![A vtable structure](Images/vtable_structure.png)

The vtable itself gets the same name as its structure, without `_struct`:

![A vtable in memory](Images/vtable_in_memory.png)

### Names

New names are `vtable_<offset>` and `vfunc_<offset>`, where the offset is in decimal, from the start of the segment. This keeps them the same when ASLR moves the binary. Vtables and functions that already have a name, from symbols or from you, keep it.

The comment "Was called from offset: ..." holds the offsets of the calls, in hexadecimal, also from the start of their segment.

### Structure offsets in the disassembly

![A call with a structure offset](Images/stroff2.png)

A call that reached several classes can show only one of their structures. The xrefs list all of the functions.

### Xrefs

Every function that was called virtually has an xref from each of those calls:

![Xrefs](Images/xref.gif)

## Limitations

* If the function's address is loaded before another call, no breakpoint is placed. Virtuailor prints a warning with the call's address.
* A structure is built the first time its vtable is seen, and isn't rebuilt later.
* A call is processed once per vtable in each IDA session. After restoring a snapshot, restart IDA before running the program again.

### What was tested on IDA 9.5

| Target | Status |
| --- | --- |
| Linux x64 (GCC), x86 (Clang) | Tested with the local debugger |
| Windows x64 PE with Control Flow Guard (Clang, MSVC ABI) | Tested with the remote debugger, under Wine |
| AArch64 | Breakpoint placement on calls only, not at runtime |
| Binaries built by MSVC, Windows itself, XFG, kernel drivers | Not tested |

## How it works

* `Main.py` goes over the code in the range and adds the breakpoints.
* `vtableAddress.py` decodes each call and finds the register that holds the vtable and the function's offset in it.
* `BPCond.py` is the breakpoint condition. It is filled in for each call, and does the work when the breakpoint is hit.
* `AddBP.py` sets the breakpoints, and `GUI.py` is the address range dialog.

## Talks

Gal Zaban presented the original tool at REcon Brussels, Troopers and WarCon: [recording](https://www.youtube.com/watch?v=Xk75TM7NmtA).

## Thanks

From the original author: REcon Brussels, Troopers, Warcon crews, Nana, @tmr232, @matalaz, @oryandp, @talkain, @shiftreduce

## License

GNU GPL v3, see [LICENSE](LICENSE).
