# Adds the calls that reached other modules (DLLs) to the database. Their code isn't in the database, so a function is
# known by its module and offset: "combase.dll+0x1a2b0". Only recordings have these calls, not breakpoints.
import ida_bytes
import ida_funcs
import ida_ida
import ida_nalt
import ida_name
import ida_pro
import ida_typeinf
import ida_xref
import idc

import ReplayTool

CALL_COMMENT = "Virtual call to: "
# The same as in BPCond.py, which can't share code because it's copied into the breakpoints
MEMBER_COMMENT = "Was called from offset: "
VTABLE_COMMENT = "only the called functions are known"
# IDA's limit for a comment is 1024
MAX_COMMENT = 900


def describe(location):
    return "%s+0x%x" % (location.module, location.offset)


def identifier(module):
    return "".join(c if c.isalnum() or c == "_" else "_" for c in module)


def extend_list(text, prefix, item, replaced=None):
    """
    Adds an item to the line of a comment that starts with prefix, and keeps the other lines
    :param replaced: an item that the new one takes the place of, if it's there
    """
    lines = text.split("\n") if text else []
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            items = line[len(prefix):].split(", ")
            if replaced in items:
                items[items.index(replaced)] = item
                lines[i] = prefix + ", ".join(items)
                return "\n".join(lines)
            if item in items or items[-1] == "...":
                return text
            lines[i] += ", " + (item if len(text) + len(item) < MAX_COMMENT else "...")
            return "\n".join(lines)
    return "\n".join(lines + [prefix + item])


def add_call_comment(call_addr, function, method):
    old = ida_bytes.get_cmt(call_addr, False) or ""
    place = describe(function)
    if method:
        # An earlier recording might not have shown the interface
        new = extend_list(old, CALL_COMMENT, "%s (%s)" % (method, place), place)
    else:
        new = extend_list(old, CALL_COMMENT, place)
    if new != old:
        ida_bytes.set_cmt(call_addr, new, False)


def open_vtable_struct(table):
    """
    :param table: ReplayTool.Location of the vtable's start
    :return: the structure's type, which is created without members if it doesn't exist
    """
    build = "(timestamp 0x%x)" % table.timestamp
    # IDA also shows it next to the calls
    comment = "Vtable at %s %s, %s" % (describe(table), build, VTABLE_COMMENT)
    base_name = "%s_vtable_%X_struct" % (identifier(table.module), table.offset)
    # Offsets are different in each build of a module, so another build gets its own structure
    for name in (base_name, "%s_%x" % (base_name, table.timestamp)):
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(None, name):
            if not tif.create_udt(ida_typeinf.udt_type_data_t()) \
                    or tif.set_named_type(None, name) != ida_typeinf.TERR_OK:
                break
            tif.set_type_cmt(comment)
            return tif
        if build in (tif.get_type_cmt() or ""):
            return tif
    print("Virtuailor - Failed to create struct: " + base_name)
    return None


def add_vtable(call, table, function):
    """
    Adds the function to the vtable's structure, and uses the structure in the call
    :param function: ReplayTool.Location, None if it's unknown
    """
    ptr_size = 8 if ida_ida.inf_is_64bit() else 4
    tif = open_vtable_struct(table)
    if not tif:
        return
    # Entries that weren't called are unknown, until another call or recording has them
    for slot in range(tif.get_size() if tif.get_udt_nmembers() > 0 else 0, call.offset + 1, ptr_size):
        udm = ida_typeinf.udm_t()
        udm.name = "field_%X" % slot
        udm.offset, udm.size = slot * 8, ptr_size * 8
        udm.type = ida_typeinf.tinfo_t("void *")
        tif.add_udm(udm)
    index, udm = tif.get_udm_by_offset(call.offset * 8)
    if udm is None:
        return
    if function and udm.name == "field_%X" % call.offset:
        if function.module == ReplayTool.DATABASE:
            name = ida_name.get_name(ida_nalt.get_imagebase() + function.offset)
        else:
            name = "%s_%X" % (identifier(function.module), function.offset)
        if name and tif.rename_udm(index, name) != ida_typeinf.TERR_OK:
            tif.rename_udm(index, "%s_%X" % (name, call.offset))
    call_addr = ida_nalt.get_imagebase() + call.call_offset
    tif.set_udm_cmt(index, extend_list(udm.cmt, MEMBER_COMMENT, hex(call_addr - idc.get_segm_start(call_addr))))
    # Keeps a structure from the database, which has all of the functions, or one that the user chose
    if not ida_bytes.is_stroff(ida_bytes.get_flags(call.address), call.operand):
        idc.op_stroff(call.address, call.operand, tif.get_tid(), call.adjust)


def can_replace_struct(call):
    """
    :return: whether the call shows no structure, or one from add_vtable
    """
    if not ida_bytes.is_stroff(ida_bytes.get_flags(call.address), call.operand):
        return True
    path, delta = ida_pro.tid_array(ida_nalt.MAXSTRUCPATH), ida_pro.sval_pointer()
    if ida_bytes.get_stroff_path(path.cast(), delta.cast(), call.address, call.operand) == 0:
        return False
    tif = ida_typeinf.tinfo_t()
    return tif.get_type_by_tid(path[0]) and (tif.get_type_cmt() or "").endswith(VTABLE_COMMENT)


def use_method(call, method):
    """
    Uses the interface's own structure in the call, and the method's parameters, which the decompiler shows too
    """
    call_addr = ida_nalt.get_imagebase() + call.call_offset
    if can_replace_struct(call):
        idc.op_stroff(call.address, call.operand, idc.import_type(-1, method.vtable_type.get_type_name()), call.adjust)
    if not ida_nalt.get_op_tinfo(ida_typeinf.tinfo_t(), call_addr, 0):
        ida_typeinf.apply_callee_tinfo(call_addr, method.type.get_pointed_object())
        ida_nalt.set_op_tinfo(call_addr, 0, method.type)


def add_call(call, table, function, method):
    """
    :param call: vtableAddress.VirtualCall
    :param table: ReplayTool.Location of the vtable's start
    :param function: ReplayTool.Location, None if it's unknown
    :param method: ComInterfaces.Method, None if it's unknown
    """
    call_addr = ida_nalt.get_imagebase() + call.call_offset
    if function and function.module == ReplayTool.DATABASE:
        func = ida_nalt.get_imagebase() + function.offset
        ida_funcs.add_func(func)
        is_tail_call = not idc.print_insn_mnem(call_addr).upper().startswith(("CALL", "BLR"))
        ida_xref.add_cref(call_addr, func, (ida_xref.fl_JN if is_tail_call else ida_xref.fl_CN) | ida_xref.XREF_USER)
    elif function:
        add_call_comment(call_addr, function, method)
    if table.module == ReplayTool.DATABASE:
        return
    if not method and table.module and table.offset >= 0:
        add_vtable(call, table, function)
