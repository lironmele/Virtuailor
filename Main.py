from __future__ import print_function
import ida_bytes
import ida_ida
import idautils
import idaapi

# Reloads the modules when the script runs again. IDA 9.5 runs scripts in their own namespace, where
# require() doesn't define the module's name, so they are also imported
for module in ("AddBP", "vtableAddress", "GUI"):
    idaapi.require(module)
import AddBP
import GUI
import vtableAddress


def add_bp_to_virtual_calls(start, end):
    """
    :return: The number of breakpoints that were placed
    """
    if vtableAddress.get_processor_architecture() is None:
        print("Virtuailor - Architecture is not supported. Supported architectures are Intel x64/x32 and Arm x64")
        return 0
    count = 0
    for ea in idautils.Heads(start, end):
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            cond, bp_address = vtableAddress.write_vtable2file(ea)
            if cond != "":
                AddBP.add(bp_address, cond)
                count += 1
    return count


if __name__ == '__main__':
    idaapi.set_script_timeout(0)
    # You can change the default virtual calls address range
    address_range = GUI.ask_range(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea())
    if address_range:
        print("Virtuailor - Started")
        print("Virtuailor - Finished, %d breakpoints were added" % add_bp_to_virtual_calls(*address_range))
