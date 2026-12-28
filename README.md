# Virtuailor

An IDAPython tool that reconstructs C++ vtables from what the program really does. It finds the virtual calls in the binary, sees which vtable each of them used, and adds what it learned to the database. It can learn from a live debugging session, with a conditional breakpoint on each call, or from a [Time Travel Debugging](https://aka.ms/ttd) (TTD) recording.

This is a fork of [0xgalz/Virtuailor](https://github.com/0xgalz/Virtuailor) by Gal Zaban, ported to IDA 9.5. For IDA 7.x, use the original.

## What it adds to the database

* A structure for each vtable, with one member per virtual function
* Names for vtables and virtual functions that don't have one
* The structure's member in the disassembly of the call: `call [rax+vtable_16_struct.vfunc_624]`
* An xref from the call to every function it reached
* A comment on the structure's member, listing the calls that used it

## Requirements

* IDA 9.5 with Python 3
* A debugger that can run the target, local or remote, or a TTD recording of it
* An Intel x86, Intel x64 or AArch64 binary

## Installation

Put the whole folder in IDA's user plugins folder, as `plugins/Virtuailor`, and restart IDA. The user folder is `%APPDATA%\Hex-Rays\IDA Pro` on Windows and `~/.idapro` on Linux and macOS.

You can also use Virtuailor without installing it: choose File -> Script file... and open `Main.py`, instead of choosing Edit -> Plugins -> Virtuailor.

## Usage

### With a debugger

1. Optional, but recommended: take a database snapshot (Ctrl+Shift+T).
2. Choose Edit -> Plugins -> Virtuailor.
3. Choose the address range. To target the whole binary, leave both addresses as they are.
4. Choose "Add breakpoints" and press OK. Then start the program with IDA's debugger and use the features you want to understand. Only calls that actually run are resolved.

The breakpoints don't stop the program. They are saved in the database and work without Virtuailor installed. To remove them, delete them from IDA's breakpoint list.

For AArch64, you can debug through a remote GDB server.

This recording is from the original version, so its dialog looks a little different:

![How to use](Images/howto.gif)

### With a TTD recording

Use this when you can't, or don't want to, debug the program from IDA, for example when it's a service in a VM. It works in IDA for Windows, on Windows x86, x64 and Arm64 binaries.

Once, on the computer with IDA:

* Get `VirtuailorTrace.exe`, the tool that reads recordings, and put it in the `ttd` folder. It's in the "Virtuailor" artifact of the latest [TTD workflow run](../../actions/workflows/ttd.yml), or you can build it with `ttd/build.cmd`.
* Install [WinDbg](https://aka.ms/windbg/download), which has Microsoft's replay engine. Without WinDbg, copy `TTDReplay.dll` and `TTDReplayCPU.dll` (x64) to the `ttd` folder.

Then:

1. On the computer that runs the program, [install TTD](https://learn.microsoft.com/windows-hardware/drivers/debuggercmds/time-travel-debugging-ttd-exe-command-line-util) and record the process as an administrator. `-module` makes the recording smaller and faster:

   ```
   ttd.exe -accepteula -attach <PID> -module <name of your binary> -out <existing folder>
   ```

2. Use the features you want to understand, and stop the recording with `ttd.exe -stop <PID>`. TTD can't detach from the process, so restart it when you're done.
3. Copy the `.run` file to the computer with IDA.
4. Open the binary's database, press the Virtuailor button in the toolbar (or File -> Load file -> Import TTD recording into Virtuailor...), and choose the file.

   ![The toolbar button](Images/import.png)

To use only part of the binary, choose Edit -> Plugins -> Virtuailor instead, which asks for an address range too.

The database has to be of the same build as the binary in the recording. You can import several recordings into the same database, and each one adds to what's already there. TTD can't record drivers or protected processes (PPL).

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

* With a recording, vtables that are in another module are skipped, because the database doesn't have their contents. Virtuailor prints the names of these modules.
* Loops over tables of functions, such as the C runtime's initializers, look like virtual calls and get structures too.
* If the function's address is loaded before another call, no breakpoint is placed. Virtuailor prints a warning with the call's address.
* A structure is built the first time its vtable is seen, and isn't rebuilt later.

### What was tested on IDA 9.5

| Target | Status |
| --- | --- |
| Linux x64 (GCC), x86 (Clang) | Tested with the local debugger |
| Windows x64 PE with Control Flow Guard (Clang, MSVC ABI) | Tested with the remote debugger, under Wine |
| TTD recordings of Windows x86 and x64 (MSVC, with and without Control Flow Guard) | Tested, with the replay tool and IDA run separately |
| TTD recordings of Arm64 | Not tested |
| AArch64 | Breakpoint placement on calls only, not at runtime |
| Binaries built by MSVC, Windows itself, XFG, kernel drivers | Not tested |

## How it works

* `virtuailor_plugin.py` adds the toolbar button and the menu items.
* `Main.py` goes over the code in the range, and adds the breakpoints or imports the recording.
* `vtableAddress.py` decodes each call and finds the register that holds the vtable and the function's offset in it.
* `BPCond.py` adds a vtable that a call used to the database. It is copied into the condition of each breakpoint.
* `AddBP.py` sets the breakpoints, and `GUI.py` is the dialog.
* `TraceImport.py` adds the vtables from a recording. `ReplayTool.py` gets them by running `ttd/VirtuailorTrace.exe`, which replays the recording and reads the vtable's register at each call.

## Talks

Gal Zaban presented the original tool at REcon Brussels, Troopers and WarCon: [recording](https://www.youtube.com/watch?v=Xk75TM7NmtA).

## Thanks

From the original author: REcon Brussels, Troopers, Warcon crews, Nana, @tmr232, @matalaz, @oryandp, @talkain, @shiftreduce

## License

GNU GPL v3, see [LICENSE](LICENSE).
