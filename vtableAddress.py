from __future__ import print_function
import os

import ida_ida
import ida_idp
import ida_nalt
import ida_ua
import idc

CONDITION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "BPCond.py")
STACK_REGISTERS = ("rsp", "esp", "rbp", "ebp", "SP", "X29")


def get_processor_architecture():
    """
    :return: "Intel" (32 or 64 bit), "ARM" (64 bit only) or None when it isn't supported
    """
    if ida_idp.ph.id == ida_idp.PLFM_386 and ida_ida.inf_is_32bit_or_higher():
        return "Intel"
    if ida_idp.ph.id == ida_idp.PLFM_ARM and ida_ida.inf_is_64bit():
        return "ARM"
    return None


def decode(ea):
    insn = ida_ua.insn_t()
    return insn if ida_ua.decode_insn(insn, ea) > 0 else None


def pointer_size():
    return 8 if ida_ida.inf_is_64bit() else 4


def get_memory_operand(insn, n):
    """
    :return: (register number, displacement) of a [reg+disp] operand, None for any other operand
    """
    op = insn.ops[n]
    if op.type not in (ida_ua.o_phrase, ida_ua.o_displ):
        return None
    reg = op.reg
    if get_processor_architecture() == "Intel":
        if op.specflag1:  # has a SIB byte
            sib, rex = op.specflag2, insn.insnpref
            index = ((sib >> 3) & 7) | (8 if rex & 2 else 0)
            if index != 4:  # a scaled index: a jump/function table, not a vtable
                return None
            reg = (sib & 7) | (8 if rex & 1 else 0)
    elif op.type == ida_ua.o_phrase:  # [Xn,Xm]
        return None
    displacement = op.addr if op.type == ida_ua.o_displ else 0
    bits = pointer_size() * 8
    displacement &= (1 << bits) - 1
    if displacement >> (bits - 1):
        displacement -= 1 << bits
    return reg, displacement


def is_call(insn):
    return bool(insn.get_canon_feature() & ida_idp.CF_CALL)


def is_guard_call(insn):
    """CFG checks (and incremental linking stubs) that come before the virtual call"""
    target = idc.print_operand(insn.ea, 0)
    return "guard_check_icall" in target or "nullsub" in target


def changes_register(insn, reg):
    return bool(insn.get_canon_feature() & ida_idp.CF_CHG1) and insn.ops[0].type == ida_ua.o_reg \
        and insn.ops[0].reg == reg


def previous_instructions(ea):
    start = idc.get_func_attr(ea, idc.FUNCATTR_START)
    while start != idc.BADADDR and ea > start:
        ea = idc.prev_head(ea, start)
        if ea == idc.BADADDR:
            return
        insn = decode(ea)
        if insn:
            yield insn


def find_function_load(call):
    """
    Finds the instruction that loads the function's address from the vtable, for "call reg"
    :return: the load instruction, None if it wasn't found
    """
    reg = call.ops[0].reg
    for insn in previous_instructions(call.ea):
        if is_call(insn) and not is_guard_call(insn):
            print("Virtuailor - Warning! At address 0x%08x: The vtable assignment might be in another function "
                  "(Maybe %s), could not place BP." % (call.ea, idc.print_operand(insn.ea, 0)))
            return None
        if changes_register(insn, reg):
            mnem = insn.get_canon_mnem().lower()
            if mnem == "mov" and insn.ops[1].type == ida_ua.o_reg:
                reg = insn.ops[1].reg  # the address was only copied, keep looking for its load
            elif mnem in ("mov", "ldr"):
                return insn
            else:
                return None
    return None


def get_adjustment(load, reg):
    """
    Unoptimized code advances the register to the function's entry before the load:
        mov rax, [rax] / add rax, 8 / mov rdx, [rax]
    :return: the number of bytes that were added to the vtable's address
    """
    adjust = 0
    for insn in previous_instructions(load.ea):
        if is_call(insn):
            break
        if changes_register(insn, reg):
            if insn.get_canon_mnem().lower() != "add":
                break
            if insn.ops[1].type == ida_ua.o_imm:
                adjust += insn.ops[1].value
            elif insn.ops[1].type == ida_ua.o_reg and insn.ops[1].reg == reg \
                    and insn.ops[2].type == ida_ua.o_imm:  # ADD X8, X8, #imm
                adjust += insn.ops[2].value
            else:
                break
    return adjust


def get_bp_condition(call_addr, register_vtable, adjust, offset, operand):
    with open(CONDITION_FILE, "r") as f1:
        bp_cond_text = f1.read()
    for name, value in (("call_offset", call_addr - ida_nalt.get_imagebase()), ("register_vtable", register_vtable),
                        ("adjust", adjust), ("offset", offset), ("operand", operand)):
        bp_cond_text = bp_cond_text.replace("<<<%s>>>" % name, str(value))
    return bp_cond_text


def write_vtable2file(call_addr):
    """
    :param call_addr: The address of a call instruction
    :return: The break point condition and the break point address, ("", BADADDR) if it isn't a virtual call
    """
    not_virtual = "", idc.BADADDR
    call = decode(call_addr)
    if not call or not is_call(call):
        return not_virtual

    if call.ops[0].type == ida_ua.o_reg:
        # The function's address was loaded earlier: break on the load, where the vtable is known
        bp_insn, operand = find_function_load(call), 1
        if not bp_insn:
            return not_virtual
    else:
        bp_insn, operand = call, 0  # call [reg+offset]

    memory = get_memory_operand(bp_insn, operand)
    if not memory:
        return not_virtual
    reg, displacement = memory
    register_vtable = ida_idp.get_reg_name(reg, pointer_size())
    if register_vtable in STACK_REGISTERS:
        return not_virtual
    adjust = get_adjustment(bp_insn, reg)
    offset = displacement + adjust
    if offset < 0 or offset % pointer_size():
        return not_virtual
    return get_bp_condition(call_addr, register_vtable, adjust, offset, operand), bp_insn.ea
