# Virtuailor

An IDAPython tool that reconstructs C++ vtables from what the program really does. It finds the virtual calls in the binary, sees which vtable each of them used, and adds what it learned to the database. It learns from a [Time Travel Debugging](https://aka.ms/ttd) (TTD) recording of the program, or from a live debugging session.

With a recording, you record the program once, wherever it runs, and import the file with a button in IDA. IDA never has to run or debug the program.

This is a fork of [0xgalz/Virtuailor](https://github.com/0xgalz/Virtuailor) by Gal Zaban, ported to IDA 9.5. For IDA 7.x, use the original.

## What it adds to the database

* A structure for each vtable, with one member per virtual function
* Names for vtables and virtual functions that don't have one
* The structure's member in the disassembly of the call: `call [rax+vtable_16_struct.vfunc_624]`
* An xref from the call to every function it reached
* A comment on the structure's member, listing the calls that used it
* With a recording, the module and offset of functions that were called in other DLLs, including COM objects: `Virtual call to: library.dll+0x1010`
* With a recording, the interface and method of calls to COM objects, in the disassembly and in the decompiler: `link->lpVtbl->SetHotkey(link, 0x41u)`

## Requirements

* IDA 9.5 with Python 3
* An Intel x86, Intel x64 or AArch64 binary
* For recordings: IDA for Windows, a Windows binary, and [WinDbg](https://aka.ms/windbg/download) on the same computer as IDA
* For live debugging: a debugger that can run the target, local or remote

## Installation

1. Download the "Virtuailor" artifact of the latest [TTD workflow run](../../actions/workflows/ttd.yml), which includes everything, and extract it. You have to be signed in to GitHub.
2. Put its `Virtuailor` folder in IDA's user plugins folder, `%APPDATA%\Hex-Rays\IDA Pro\plugins`, and restart IDA. On Linux and macOS it's `~/.idapro/plugins`.

### What is VirtuailorTrace.exe?

A helper that Virtuailor runs by itself to read recordings. Virtuailor is the Python code that runs inside IDA, and you never have to start the helper. It's a separate program because Microsoft's replay engine, `TTDReplay.dll`, only has a C++ interface.

It isn't in the repository, only in the download. If you cloned the repository, build it with `ttd/build.cmd`, or copy it from the download to the `ttd` folder. Live debugging works without it.

The replay engine comes from the installed WinDbg. On a computer without WinDbg, copy `TTDReplay.dll` and `TTDReplayCPU.dll` (x64) to the `ttd` folder.

## Usage

Optional, but recommended: take a database snapshot first (Ctrl+Shift+T).

### With a TTD recording

1. On the computer that runs the program, [install TTD](https://learn.microsoft.com/windows-hardware/drivers/debuggercmds/time-travel-debugging-ttd-exe-command-line-util) and record the process as an administrator. `-module` makes the recording smaller and faster, and calls into other modules are still resolved:

   ```
   ttd.exe -accepteula -attach <PID> -module <name of your binary> -out <existing folder>
   ```

2. Use the features you want to understand, and stop the recording with `ttd.exe -stop <PID>`. TTD can't detach from the process, so restart it when you're done.
3. Copy the `.run` file to the computer with IDA.
4. Open the binary's database, press ![the Virtuailor button](Images/import.png) in the toolbar, and choose the file. The same command is in File -> Load file.

Only calls that ran in the recording are resolved, and only calls from the binary in the database. To see the calls that another module makes, import the same recording into that module's database. For that, record without `-module`, or repeat it for each module. The database has to be of the same build as the binary in the recording. You can import several recordings into the same database, and each one adds to what's already there. TTD can't record drivers or protected processes (PPL).

To use only part of the binary, choose Edit -> Plugins -> Virtuailor instead, which asks for an address range too.

### With a live debugging session

1. Choose Edit -> Plugins -> Virtuailor.
2. Choose the address range. To target the whole binary, leave both addresses as they are.
3. Choose "Add breakpoints" and press OK. Then start the program with IDA's debugger and use the features you want to understand. Only calls that actually run are resolved.

Virtuailor places a conditional breakpoint on each virtual call. The breakpoints don't stop the program. They are saved in the database and work without Virtuailor installed. To remove them, delete them from IDA's breakpoint list.

For AArch64, you can debug through a remote GDB server.

This recording is from the original version, which was a script and had a different dialog:

![How to use](Images/howto.gif)

### Without installing it

Choose File -> Script file... and open `Main.py`. It shows the same dialog as Edit -> Plugins -> Virtuailor.

## Which calls it finds

| Code | Where the vtable is read, and where the breakpoint goes |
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

### Calls to other modules

A virtual call can reach another module, such as the DLL that implements a COM object. The database doesn't have that module's code, so with a recording Virtuailor adds what the recording shows:

* A comment on the call with each function it reached, such as `Virtual call to: library.dll+0x1010`. The offset is in hexadecimal, from the module's image base. To see the function, open the same build of the module in IDA and go to its image base plus the offset.
* A structure for the vtable, such as `library_dll_vtable_E300_struct`. Only the functions that were called have names, and the rest are `field_<offset>`. Another call or recording that uses the same vtable adds to it. The structure's comment has the timestamp of the module's build, and another build gets its own structure.

Tables that aren't in any module, such as vtables that COM creates on the heap, get only the comment.

### COM interfaces

A program gets a COM object by asking for an interface by its ID, with `QueryInterface`, `CoCreateInstance` or any other function that takes an ID and then a pointer for the result. The recording shows which vtable each request returned, so calls through that vtable show the interface and the method:

* In the disassembly, `call [rax+IShellLinkWVtbl.SetHotkey]`, with a comment: `Virtual call to: IShellLinkW::SetHotkey (windows.storage.dll+0x2512e0)`. IDA also names the parameters.
* In the decompiler, `link->lpVtbl->SetHotkey(link, 0x41u)`. A function that is already open needs a refresh (F5).

The names come from files that IDA includes, so nothing is downloaded. This works for interfaces that are in IDA's `clsid.cfg` and in its Windows types. To add an interface of your own, add its ID to `clsid.cfg`, and a structure named `<interface>Vtbl` with its methods to the database. The rest are shown by module and offset. So are objects that the binary got without asking by an ID, for example from a method that returns a specific interface.

A call that reaches several interfaces lists all of them in the comment. A call through a COM proxy shows the right method, but the module and offset are of the proxy, usually in `combase.dll` or `rpcrt4.dll`, and not of the object behind it.

### Structure offsets in the disassembly

![A call with a structure offset](Images/stroff2.png)

A call that reached several classes can show only one of their structures. The xrefs list all of the functions.

### Xrefs

Every function that was called virtually has an xref from each of those calls:

![Xrefs](Images/xref.gif)

## Limitations

* Functions in other modules are shown by offset, without their symbols, unless they are methods of a known COM interface. They don't have xrefs.
* Live debugging skips calls to vtables in other modules. Only recordings have them.
* Loops over tables of functions, such as the C runtime's initializers, look like virtual calls and get structures too.
* If the function's address is loaded before another call, the call is skipped. Virtuailor prints a warning with the call's address.
* A structure is built the first time its vtable is seen, and isn't rebuilt later.

### What was tested on IDA 9.5

| Target | Status |
| --- | --- |
| Linux x64 (GCC), x86 (Clang) | Tested with the local debugger |
| Windows x64 PE with Control Flow Guard (Clang, MSVC ABI) | Tested with the remote debugger, under Wine |
| TTD recordings of Windows x86 and x64 (MSVC, with and without Control Flow Guard) | Tested, with the replay tool and IDA run separately |
| Calls to a C++ object in a DLL, a COM object and a COM proxy, in the same recordings, with and without `-module` | Tested in the same way |
| TTD recordings of Arm64 | Not tested |
| AArch64 | Breakpoint placement on calls only, not at runtime |
| Binaries built by MSVC, Windows itself, XFG, kernel drivers | Not tested |

## How it works

* `virtuailor_plugin.py` adds the toolbar button and the menu items.
* `Main.py` goes over the code in the range, and adds the breakpoints or imports the recording.
* `vtableAddress.py` decodes each call and finds the register that holds the vtable and the function's offset in it.
* `BPCond.py` adds a vtable that a call used to the database. It is copied into the condition of each breakpoint.
* `AddBP.py` sets the breakpoints, and `GUI.py` is the dialog.
* `TraceImport.py` adds the vtables from a recording, and `OtherModules.py` adds the calls that reached other modules. `ComInterfaces.py` finds the names of COM interfaces and methods. `ReplayTool.py` gets them by running `ttd/VirtuailorTrace.exe`, which replays the recording and reads the vtable's register at each call.

## Talks

Gal Zaban presented the original tool at REcon Brussels, Troopers and WarCon: [recording](https://www.youtube.com/watch?v=Xk75TM7NmtA).

## Thanks

From the original author: REcon Brussels, Troopers, Warcon crews, Nana, @tmr232, @matalaz, @oryandp, @talkain, @shiftreduce

## License

GNU GPL v3, see [LICENSE](LICENSE).
