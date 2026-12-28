# What Virtuailor does with a vtable that a call used. It has two users:
#    * The breakpoints: this whole file becomes the start of their condition text (see
#      vtableAddress.get_bp_condition), so saved breakpoints keep working when the IDB is reopened without
#      Virtuailor. That's why everything, including the imports, is inside the function.
#    * TraceImport.py, for vtables that come from a TTD recording.
# Parameters:
#    * call_offset -> The offset of the virtual call from the image base (survives ASLR rebasing)
#    * adjust -> How far into the vtable the register already points
#    * offset -> The offset of the called function from the vtable base pointer
#    * operand -> The operand of the instruction at ip that reads the vtable
#    * ip -> The instruction that reads the vtable, where the breakpoint is
#    * register_value -> The value of the register that points to the vtable (or into it, see adjust)
#    * read_ptr -> Reads a pointer from the debugged process or from the database
# Returns whether the register pointed to a vtable


def virtuailor_hook(call_offset, adjust, offset, operand, ip, register_value, read_ptr):
    import ida_bytes, ida_funcs, ida_ida, ida_name, ida_nalt, ida_segment, ida_typeinf, ida_ua, ida_xref
    import idc

    ptr_size = 8 if ida_ida.inf_is_64bit() else 4

    def is_executable(ea):
        return idc.get_segm_start(ea) != idc.BADADDR and (
            idc.get_segm_attr(ea, idc.SEGATTR_PERM) & ida_segment.SEGPERM_EXEC != 0
            or idc.get_segm_attr(ea, idc.SEGATTR_TYPE) == ida_segment.SEG_CODE)

    def offset_in_segment(ea):
        return ea - idc.get_segm_start(ea)

    def name_function(ea):
        """Names a virtual function, unless it already has a meaningful name, and returns its name"""
        if not ida_funcs.get_func(ea):
            # Fixes undefined virtual functions (common in firmware)
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
                ida_ua.create_insn(ea)
            ida_funcs.add_func(ea)
        name = ida_name.get_name(ea)
        if name == "" or name.startswith(("sub_", "loc_", "unk_")):
            name = "vfunc_%d" % offset_in_segment(ea)
            ida_name.set_name(ea, name, ida_name.SN_FORCE | ida_name.SN_NOWARN)
            name = ida_name.get_name(ea) or name
        return name

    def name_vtable(ea):
        if not ida_bytes.has_name(ida_bytes.get_flags(ea)):
            ida_name.set_name(ea, "vtable_%d" % offset_in_segment(ea), ida_name.SN_FORCE | ida_name.SN_NOWARN)
        return ida_name.get_name(ea) or "vtable_%d" % offset_in_segment(ea)

    def create_vtable_struct(name, vtable):
        udt = ida_typeinf.udt_type_data_t()
        used = set()
        slot = 0
        while True:
            func = read_ptr(vtable + slot)
            is_func = bool(func) and is_executable(func)
            # The table ends at the first value that isn't a function, or where another one starts
            if slot > offset and (not is_func or ida_xref.get_first_dref_to(vtable + slot) != idc.BADADDR):
                break
            member = name_function(func) if is_func else "field_%X" % slot
            if member in used:
                member = "%s_%X" % (member, slot)
            used.add(member)
            udm = ida_typeinf.udm_t()
            udm.name = member
            udm.offset = slot * 8  # in bits
            udm.size = ptr_size * 8
            udm.type = ida_typeinf.tinfo_t("void *")
            udt.push_back(udm)
            slot += ptr_size
        tif = ida_typeinf.tinfo_t()
        if not tif.create_udt(udt) or tif.set_named_type(None, name) != ida_typeinf.TERR_OK:
            print("Virtuailor - Failed to create struct: " + name)
            return None
        return tif

    def get_struct_name(vtable_name):
        # The vtable name can hold characters that aren't valid in a type name (??_7Foo@@6B@)
        return "".join(c if c.isalnum() or c == "_" else "_" for c in vtable_name) + "_struct"

    comment_prefix = "Was called from offset: "

    def get_callers(udm):
        return udm.cmt[len(comment_prefix):].split(", ") if udm.cmt.startswith(comment_prefix) else []

    def is_known_call(vtable, caller):
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(None, get_struct_name(ida_name.get_name(vtable))):
            return False
        udm = tif.get_udm_by_offset(offset * 8)[1]
        return udm is not None and caller in get_callers(udm)

    def add_member_comment(tif, caller):
        index, udm = tif.get_udm_by_offset(offset * 8)
        if udm is None:
            return
        if not udm.cmt:
            tif.set_udm_cmt(index, comment_prefix + caller)
        elif udm.cmt.startswith(comment_prefix) and caller not in get_callers(udm):
            tif.set_udm_cmt(index, udm.cmt + ", " + caller)

    vtable = register_value - adjust
    call_addr = ida_nalt.get_imagebase() + call_offset
    caller = hex(offset_in_segment(call_addr))
    # The database itself tells which calls were already handled, so it stays right after an undo or
    # when a snapshot is restored
    if is_known_call(vtable, caller):
        return True

    # Indirect calls through ordinary function pointers aren't vtables: the table can't be on the
    # heap or the stack, the called entry has to point to code, and so do the ones before it (or be null)
    if idc.get_segm_start(vtable) == idc.BADADDR:
        return False
    if not idc.get_segm_attr(vtable, idc.SEGATTR_FLAGS) & ida_segment.SFL_LOADER \
            and idc.get_segm_attr(vtable, idc.SEGATTR_PERM) & ida_segment.SEGPERM_WRITE:
        return False
    func = read_ptr(vtable + offset)
    if not func or not is_executable(func):
        return False
    for slot in range(0, offset, ptr_size):
        entry = read_ptr(vtable + slot)
        if entry and not is_executable(entry):
            return False

    name_function(func)
    struct_name = get_struct_name(name_vtable(vtable))
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, struct_name):
        tif = create_vtable_struct(struct_name, vtable)
    if tif:
        add_member_comment(tif, caller)
        idc.op_stroff(ip, operand, tif.get_tid(), adjust)
    is_tail_call = not idc.print_insn_mnem(call_addr).upper().startswith(("CALL", "BLR"))
    ida_xref.add_cref(call_addr, func, (ida_xref.fl_JN if is_tail_call else ida_xref.fl_CN) | ida_xref.XREF_USER)
    return True
