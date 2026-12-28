"""
Checks ReplayTool on a real recording, without IDA: python test_tool.py <target.exe> <recording.run> <target.map> <library.map>
The calls are taken from dumpbin's disassembly, and the values are compared to the vtables in the linker's map.
"""
import os
import re
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import ReplayTool

target, recording, map_file, library_map = sys.argv[1:]
with open(target, "rb") as f:
    pe = f.read()
pe = pe[struct.unpack_from("<I", pe, 0x3c)[0]:]
timestamp, image_size = struct.unpack_from("<I", pe, 8)[0], struct.unpack_from("<I", pe, 0x50)[0]
is_64bit = struct.unpack_from("<H", pe, 24)[0] == 0x20b
base = struct.unpack_from("<Q", pe, 24 + 24)[0] if is_64bit else struct.unpack_from("<I", pe, 24 + 28)[0]


def read_map(path):
    """
    :return: {symbol: offset in the image}
    """
    with open(path) as f:
        text = f.read()
    image_base = int(re.search(r"Preferred load address is ([0-9a-f]+)", text, re.I).group(1), 16)
    return {name: int(address, 16) - image_base
            for name, address in re.findall(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16}) ", text, re.M)}


symbols, library = read_map(map_file), read_map(library_map)
vtables = {symbols[name]: name for name in ("??_7Dog@@6B@", "??_7Bird@@6B@", "??_7NeverUsed@@6B@") if name in symbols}
functions = sorted(symbols.items(), key=lambda item: item[1])

# Every instruction that reads code pointers through a register: the direct calls, and the loads that CFG uses
listing = subprocess.run(["dumpbin", "/nologo", "/disasm:nobytes", target], capture_output=True, text=True, check=True).stdout
loads = {}
for address, register, displacement in re.findall(r"^\s+([0-9A-F]{8,16}): (?:call|jmp|mov\s+\w+,)\s*(?:q|d)word ptr \[([a-z]\w{1,2})(?:\+([0-9A-F]+)h?)?\]",
                                    listing, re.M):
    if register not in ("rsp", "esp", "rbp", "ebp"):
        loads[int(address, 16) - base] = register, int(displacement or "0", 16)

# The names of the IDs in the linker's map: _GUID_0000010c_0000_0000_c000_000000000046
interface_ids = {offset: name.split("_GUID_")[1] for name, offset in symbols.items() if "_GUID_" in name}
SHELL_LINK, PERSIST = "000214f9_0000_0000_c000_000000000046", "0000010c_0000_0000_c000_000000000046"

percents = []
values, outside, interfaces = ReplayTool.run(recording, os.path.basename(target), timestamp, image_size, loads, interface_ids,
                                lambda percent: percents.append(percent) or True)



def function_at(offset):
    return [name for name, start in functions if start <= offset][-1]


found = {}
for offset, seen in values.items():
    function = function_at(offset)
    for value in seen & set(vtables):
        found.setdefault(function, set()).add(vtables[value])
print("%d instructions, progress %s, vtables by function: %s" % (len(loads), percents[-3:], found))
for name in ("?SpeakTwice@@YAHPEAUAnimal@@@Z", "?CountLegs@@YAHPEAUAnimal@@@Z") if is_64bit else \
        ("?SpeakTwice@@YAHPAUAnimal@@@Z", "?CountLegs@@YAHPAUAnimal@@@Z"):
    assert found.get(name) == {"??_7Dog@@6B@", "??_7Bird@@6B@"}, "Wrong vtables in %s" % name

# Calls that reached other modules
reached = {}
for offset, places in outside.items():
    reached.setdefault(function_at(offset), set()).update(places)
for name, places in sorted(reached.items()):
    print("%s reached %s" % (name, sorted(places, key=str)))


def places_of(name):
    """
    :return: what the call in a function reached. The loads include reading the vtable's address from the object
    """
    places = next((places for function, places in reached.items() if function.startswith("?%s@@" % name)), set())
    tables = {table for table, _ in places}
    return {(table, function) for table, function in places if function not in tables}


def symbol(name_start):
    return next(offset for name, offset in library.items() if name.startswith(name_start))


assert {(table.module, table.offset, function.module, function.offset) for table, function in places_of("PlayWithPet")} \
    == {("library.dll", symbol("??_7Cat@@6B@"), "library.dll", symbol("?Play@Cat@@"))}
(direct_table, direct), = places_of("UseComObject")
(proxy_table, proxy), = places_of("UseComProxy")
assert direct.module.lower() == direct_table.module.lower() == "windows.storage.dll"
assert proxy.module.lower() in ("combase.dll", "rpcrt4.dll") and proxy_table.module.lower().endswith(".dll")
(heap_table, heap_function), = places_of("UseHeapTable")
assert heap_table.module is None and heap_function.module.lower() == "kernelbase.dll"

requested = {table: {interface_ids[offset] for offset in ids} for table, ids in interfaces.items()}
print("Requested interfaces: %s" % requested)
assert SHELL_LINK in requested[direct_table] and PERSIST in requested[proxy_table]

for wrong, message in (((timestamp ^ 1, image_size, os.path.basename(target)), "different build"),
                       ((timestamp ^ 1, image_size, "nothing.exe"), "isn't in the recording")):
    try:
        ReplayTool.run(recording, wrong[2], wrong[0], wrong[1], loads, interface_ids)
    except ReplayTool.ReplayError as e:
        assert message in str(e), e
    else:
        raise AssertionError("Expected an error: " + message)
assert ReplayTool.run(recording, os.path.basename(target), timestamp, image_size, loads, interface_ids, lambda percent: False) is None \
    or not percents
print("OK")
