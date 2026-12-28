from __future__ import print_function
import ida_bytes
import ida_ida
import ida_kernwin
import idautils
import idaapi

# Reloads the modules when the script runs again. IDA 9.5 runs scripts in their own namespace, where
# require() doesn't define the module's name, so they are also imported
for module in ("AddBP", "BPCond", "vtableAddress", "ReplayTool", "ComInterfaces", "OtherModules", "TraceImport", "GUI"):
    idaapi.require(module)
import AddBP
import GUI
import ReplayTool
import TraceImport
import vtableAddress


def find_virtual_calls(start, end):
    """
    :return: list of vtableAddress.VirtualCall
    """
    if vtableAddress.get_processor_architecture() is None:
        print("Virtuailor - Architecture is not supported. Supported architectures are Intel x64/x32 and Arm x64")
        return []
    calls = []
    for ea in idautils.Heads(start, end):
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            call = vtableAddress.find_virtual_call(ea)
            if call:
                calls.append(call)
    return calls


def import_recording(recording, start, end):
    print("Virtuailor - Started")
    try:
        TraceImport.import_recording(recording, find_virtual_calls(start, end))
    except ReplayTool.ReplayError as e:
        print("Virtuailor - %s" % e)
        ida_kernwin.warning("Virtuailor\n\n%s" % e)


def main():
    options = GUI.ask_options(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea())
    if not options:
        return
    start, end, recording = options
    if recording:
        import_recording(recording, start, end)
        return
    print("Virtuailor - Started")
    calls = find_virtual_calls(start, end)
    for call in calls:
        AddBP.add(call.address, vtableAddress.get_bp_condition(call))
    print("Virtuailor - Finished, %d breakpoints were added" % len(calls))


if __name__ == '__main__':
    idaapi.set_script_timeout(0)
    main()
