# Finds which COM interface a vtable belongs to, so calls can show IShellLinkW::SetHotkey instead of an offset.
# A recording has the interfaces that the binary asked for by their IDs, for example with QueryInterface. The names of the
# IDs, and the methods of each interface, come from files that IDA includes.
import re
import uuid

import ida_bytes
import ida_diskio
import ida_ida
import ida_nalt
import ida_segment
import ida_typeinf

ID_LINE = re.compile(r"^guid\s+(\{[0-9A-Fa-f-]{36}\})\s+(?:IID_)?(I[A-Z]\w+)", re.M)


def read_known_ids():
    """
    :return: {the ID's bytes: the interface's name}
    """
    path = ida_diskio.getsysfile("clsid.cfg", ida_diskio.CFG_SUBDIR)
    if not path:
        return {}
    with open(path, encoding="utf-8", errors="replace") as f:
        return {uuid.UUID(guid).bytes_le: name for guid, name in ID_LINE.findall(f.read())}


def find_ids():
    """
    :return: {offset in the image: the interface's name}, for the IDs of interfaces in the database
    """
    known = read_known_ids()
    image_base = ida_nalt.get_imagebase()
    found = {}
    for n in range(ida_segment.get_segm_qty() if known else 0):
        segment = ida_segment.getnseg(n)
        data = ida_bytes.get_bytes(segment.start_ea, segment.end_ea - segment.start_ea) or b""
        for i in range(-segment.start_ea % 4, len(data) - 15, 4):
            name = known.get(data[i:i + 16])
            if name:
                found[segment.start_ea + i - image_base] = name
    return found


def has_type(til, interface):
    return ida_typeinf.tinfo_t().get_named_type(til, interface + "Vtbl")


def load_types(interfaces):
    """
    Adds Windows 10's types to the database, if they have methods of these interfaces that it doesn't have. IDA often
    chooses the types of an older version
    """
    missing = [interface for interface in interfaces if not has_type(None, interface)]
    name = "mssdk64_win10" if ida_ida.inf_is_64bit() else "mssdk_win10"
    til = ida_typeinf.load_til(name) if missing else None
    if til and any(has_type(til, interface) for interface in missing):
        ida_typeinf.add_til(name, ida_typeinf.ADDTIL_DEFAULT)


class Method:
    def __init__(self, interface, vtable_type, udm):
        self.interface = interface
        self.vtable_type = vtable_type  # tinfo_t of the structure with the interface's methods
        self.name = udm.name
        self.type = udm.type  # tinfo_t of a pointer to the function

    def __str__(self):
        return "%s::%s" % (self.interface, self.name)


def find_method(interfaces, offset):
    """
    :param interfaces: names of the interfaces that a vtable was requested as
    :param offset: the function's offset in the vtable
    :return: Method, None if it's unknown
    """
    methods = []
    for interface in sorted(interfaces):
        vtable_type = ida_typeinf.tinfo_t()
        if vtable_type.get_named_type(None, interface + "Vtbl"):
            udm = vtable_type.get_udm_by_offset(offset * 8)[1]
            if udm is not None and udm.offset == offset * 8:
                methods.append(Method(interface, vtable_type, udm))
    # The same object can be requested as a base interface too. If they don't agree, it isn't one vtable of one interface
    if not methods or len({method.name for method in methods}) > 1:
        return None
    return max(methods, key=lambda method: method.vtable_type.get_size())


def find_common_method(methods, offset):
    """
    :param methods: the Methods that a call reached
    :param offset: the function's offset in all of the vtables
    :return: the only one, or IUnknown's method if they are of different interfaces. None if there isn't one
    """
    if len({method.interface for method in methods}) > 1:
        return find_method(["IUnknown"], offset)
    return methods[0] if methods else None
