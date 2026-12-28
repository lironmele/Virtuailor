# Takes the vtables from a TTD recording (.run) instead of a live debugging session
import os
import struct

import ida_bytes
import ida_dbg
import ida_ida
import ida_kernwin
import ida_nalt
import ida_netnode

import BPCond
import ComInterfaces
import OtherModules
import ReplayTool


def get_image_info():
    """
    :return: (file name, PE timestamp, image size) of the binary in the database
    """
    header = ida_netnode.netnode("$ PE header").valobj()
    if not header or header[:4] != b"PE\0\0":
        raise ReplayTool.ReplayError("Only databases of Windows binaries (PE) can use a TTD recording")
    # The same offsets in 32 and 64 bit: FileHeader.TimeDateStamp and OptionalHeader.SizeOfImage
    return ida_nalt.get_root_filename(), struct.unpack_from("<I", header, 8)[0], struct.unpack_from("<I", header, 0x50)[0]


def import_recording(recording, calls):
    """
    :param calls: list of vtableAddress.VirtualCall
    """
    if ida_dbg.get_process_state() != ida_dbg.DSTATE_NOTASK:
        raise ReplayTool.ReplayError("Stop the debugger before importing a recording")
    image_base = ida_nalt.get_imagebase()
    loads = {call.address - image_base: (call.register, call.offset - call.adjust) for call in calls}

    interface_ids = ComInterfaces.find_ids()

    def on_progress(percent):
        ida_kernwin.replace_wait_box("Virtuailor - Reading %s (%d%%)" % (os.path.basename(recording), percent))
        return not ida_kernwin.user_cancelled()

    ida_kernwin.show_wait_box("Virtuailor - Opening %s" % os.path.basename(recording))
    try:
        results = ReplayTool.run(recording, *get_image_info(), loads, interface_ids, on_progress)
    finally:
        ida_kernwin.hide_wait_box()
    if results is None:
        print("Virtuailor - Canceled, nothing was changed")
        return
    values, outside, requested = results
    apply_results(calls, values, outside, {table: {interface_ids[offset] for offset in offsets}
                                           for table, offsets in requested.items()})


def apply_results(calls, values, outside, interfaces):
    """
    :param values: {offset of an instruction in the image: the register's values, as offsets in the image}
    :param outside: {offset of an instruction in the image: (location of the table, location of the function) of calls
                    that involve other modules, see ReplayTool.run}
    :param interfaces: {location of a vtable: names of the COM interfaces that its objects were requested as}
    """
    image_base = ida_nalt.get_imagebase()
    read_ptr = ida_bytes.get_qword if ida_ida.inf_is_64bit() else ida_bytes.get_dword
    resolved = ran = other_only = 0
    modules = set()
    ComInterfaces.load_types(set().union(*interfaces.values()))
    for call in calls:
        position = call.address - image_base
        # Sorted, so importing the same recording again gives the same result
        added = [BPCond.virtuailor_hook(call.call_offset, call.adjust, call.offset, call.operand, call.address,
                                        image_base + value, read_ptr) for value in sorted(values.get(position, ()))]
        others = sorted(outside.get(position, ()), key=str)
        methods = []
        for table, function in others:
            vtable = table._replace(offset=table.offset - call.adjust)
            method = ComInterfaces.find_method(interfaces.get(vtable, ()), call.offset)
            OtherModules.add_call(call, vtable, function, method)
            if method:
                methods.append(method)
            modules.update(place.module for place in (function or table,) if place.module != ReplayTool.DATABASE)
        # A call can show the parameters of only one method, so it has to be the one that it always uses
        method = ComInterfaces.find_common_method(methods, call.offset)
        if method and not any(added):
            OtherModules.use_method(call, method)
        if any(added):
            resolved += 1
        elif others:
            other_only += 1
        elif added:
            ran += 1
    print("Virtuailor - %d of %d virtual calls were resolved to vtables in this database" % (resolved, len(calls)))
    if other_only:
        print("Virtuailor - %d more were resolved to other modules" % other_only)
    if modules:
        print("Virtuailor - Calls reached these modules: %s" % ", ".join(sorted(modules, key=str.lower)))
    if ran:
        print("Virtuailor - %d calls ran, but not through a vtable" % ran)
    print("Virtuailor - The rest didn't run in the recording, or didn't use a vtable")
