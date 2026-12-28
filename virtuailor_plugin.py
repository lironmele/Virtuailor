# The IDA plugin: a toolbar button and a menu item that import a TTD recording, and Main.py's dialog under
# Edit -> Plugins. Everything else is imported on first use, so it doesn't slow down IDA's start.
import os
import sys

import ida_ida
import ida_idaapi
import ida_kernwin

FOLDER = os.path.dirname(os.path.abspath(__file__))
ACTION = "virtuailor:import_recording"
TOOLBAR = "VirtuailorToolBar"
MENU = "File/Load file/"


def load_main():
    if FOLDER not in sys.path:
        sys.path.append(FOLDER)
    ida_idaapi.set_script_timeout(0)
    import Main
    return Main


class ImportRecording(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        recording = ida_kernwin.ask_file(False, None, "FILTER Time Travel Debugging recordings|*.run\n"
                                                      "Choose a recording to import into this database")
        if recording:
            load_main().import_recording(recording, ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea())
        return 1

    def update(self, ctx):
        is_pe = ida_ida.inf_get_filetype() == ida_ida.f_PE
        return ida_kernwin.AST_ENABLE_FOR_IDB if is_pe and sys.platform == "win32" else ida_kernwin.AST_DISABLE_FOR_IDB


class VirtuailorPlugmod(ida_idaapi.plugmod_t):
    def __init__(self):
        super().__init__()
        self.icon = ida_kernwin.load_custom_icon(file_name=os.path.join(FOLDER, "Images", "import.png"))
        ida_kernwin.register_action(ida_kernwin.action_desc_t(
            ACTION, "Import TTD recording into Virtuailor...", ImportRecording(), None,
            "Learn vtables from a Time Travel Debugging recording (.run) of this binary. "
            "Needs a Windows binary, and IDA for Windows", self.icon))
        ida_kernwin.attach_action_to_menu(MENU, ACTION, ida_kernwin.SETMENU_APP)
        ida_kernwin.create_toolbar(TOOLBAR, "Virtuailor")
        ida_kernwin.attach_action_to_toolbar(TOOLBAR, ACTION)

    def run(self, arg):
        load_main().main()
        return True

    def term(self):
        ida_kernwin.unregister_action(ACTION)
        ida_kernwin.delete_toolbar(TOOLBAR)
        ida_kernwin.free_custom_icon(self.icon)


class VirtuailorPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI
    comment = "Reconstructs C++ vtables from a debugging session or a TTD recording"
    help = ""
    wanted_name = "Virtuailor"
    wanted_hotkey = ""

    def init(self):
        return VirtuailorPlugmod() if ida_kernwin.is_idaq() else None


def PLUGIN_ENTRY():
    return VirtuailorPlugin()
