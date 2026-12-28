"""
Checks ReplayTool on a real recording, without IDA: python test_tool.py <target.exe> <recording.run> <target.map>
The calls are taken from dumpbin's disassembly, and the values are compared to the vtables in the linker's map.
"""
import os
import re
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import ReplayTool

target, recording, map_file = sys.argv[1:]
with open(target, "rb") as f:
    pe = f.read()
pe = pe[struct.unpack_from("<I", pe, 0x3c)[0]:]
timestamp, image_size = struct.unpack_from("<I", pe, 8)[0], struct.unpack_from("<I", pe, 0x50)[0]
is_64bit = struct.unpack_from("<H", pe, 24)[0] == 0x20b
base = struct.unpack_from("<Q", pe, 24 + 24)[0] if is_64bit else struct.unpack_from("<I", pe, 24 + 28)[0]

with open(map_file) as f:
    symbols = {name: int(address, 16) - base
               for name, address in re.findall(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16}) ", f.read(), re.M)}
vtables = {symbols[name]: name for name in ("??_7Dog@@6B@", "??_7Bird@@6B@", "??_7NeverUsed@@6B@") if name in symbols}
functions = sorted(symbols.items(), key=lambda item: item[1])

# Every instruction that reads code pointers through a register: the direct calls, and the loads that CFG uses
listing = subprocess.run(["dumpbin", "/nologo", "/disasm:nobytes", target], capture_output=True, text=True, check=True).stdout
registers = {}
for address, register in re.findall(r"^\s+([0-9A-F]{8,16}): (?:call|jmp|mov\s+\w+,)\s*(?:q|d)word ptr \[([a-z]\w{1,2})(?:\+\w+)?\]",
                                    listing, re.M):
    if register not in ("rsp", "esp", "rbp", "ebp"):
        registers[int(address, 16) - base] = register

percents = []
values, others = ReplayTool.run(recording, os.path.basename(target), timestamp, image_size, registers,
                                lambda percent: percents.append(percent) or True)

found = {}
for offset, seen in values.items():
    function = [name for name, start in functions if start <= offset][-1]
    for value in seen & set(vtables):
        found.setdefault(function, set()).add(vtables[value])
print("%d instructions, progress %s, vtables by function: %s" % (len(registers), percents[-3:], found))
for name in ("?SpeakTwice@@YAHPEAUAnimal@@@Z", "?CountLegs@@YAHPEAUAnimal@@@Z") if is_64bit else \
        ("?SpeakTwice@@YAHPAUAnimal@@@Z", "?CountLegs@@YAHPAUAnimal@@@Z"):
    assert found.get(name) == {"??_7Dog@@6B@", "??_7Bird@@6B@"}, "Wrong vtables in %s" % name

for wrong, message in (((timestamp ^ 1, image_size, os.path.basename(target)), "different build"),
                       ((timestamp ^ 1, image_size, "nothing.exe"), "isn't in the recording")):
    try:
        ReplayTool.run(recording, wrong[2], wrong[0], wrong[1], registers)
    except ReplayTool.ReplayError as e:
        assert message in str(e), e
    else:
        raise AssertionError("Expected an error: " + message)
assert ReplayTool.run(recording, os.path.basename(target), timestamp, image_size, registers, lambda percent: False) is None \
    or not percents
print("OK")
