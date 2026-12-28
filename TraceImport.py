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
    registers = {call.address - image_base: call.register for call in calls}

    def on_progress(percent):
        ida_kernwin.replace_wait_box("Virtuailor - Reading %s (%d%%)" % (os.path.basename(recording), percent))
        return not ida_kernwin.user_cancelled()

    ida_kernwin.show_wait_box("Virtuailor - Opening %s" % os.path.basename(recording))
    try:
        results = ReplayTool.run(recording, *get_image_info(), registers, on_progress)
    finally:
        ida_kernwin.hide_wait_box()
    if results is None:
        print("Virtuailor - Canceled, nothing was changed")
        return
    apply_results(calls, *results)


def apply_results(calls, values, others):
    """
    :param values: {offset of an instruction in the image: the register's values, as offsets in the image}
    :param others: {offset of an instruction in the image: names of other modules it had values from}
    """
    image_base = ida_nalt.get_imagebase()
    read_ptr = ida_bytes.get_qword if ida_ida.inf_is_64bit() else ida_bytes.get_dword
    resolved = ran = other_only = 0
    for call in calls:
        position = call.address - image_base
        # Sorted, so importing the same recording again gives the same result
        added = [BPCond.virtuailor_hook(call.call_offset, call.adjust, call.offset, call.operand, call.address,
                                        image_base + value, read_ptr) for value in sorted(values.get(position, ()))]
        if any(added):
            resolved += 1
        elif position in others:
            other_only += 1
        elif added:
            ran += 1
    print("Virtuailor - %d of %d virtual calls were resolved" % (resolved, len(calls)))
    if other_only:
        names = sorted(set().union(*others.values()))
        print("Virtuailor - %d calls only used vtables of other modules, which aren't in this database: %s"
              % (other_only, ", ".join(names)))
    if ran:
        print("Virtuailor - %d calls ran, but not through a vtable" % ran)
    print("Virtuailor - The rest didn't run in the recording, or didn't use a vtable")
