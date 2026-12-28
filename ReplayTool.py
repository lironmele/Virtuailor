# Runs VirtuailorTrace.exe. Doesn't use IDA, so it can be tested without it.
import os
import shutil
import subprocess
import sys
import tempfile

TOOL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ttd")
TOOL = os.path.join(TOOL_DIR, "VirtuailorTrace.exe")
# Microsoft's replay engine. The second one is loaded by the first
DLLS = ("TTDReplay.dll", "TTDReplayCPU.dll")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class ReplayError(Exception):
    pass


def has_dlls(folder):
    return all(os.path.isfile(os.path.join(folder, dll)) for dll in DLLS)


def find_replay_dlls():
    """
    :return: The folder of the replay engine: next to the tool, or in an installed WinDbg or TTD
    """
    if has_dlls(TOOL_DIR):
        return TOOL_DIR
    command = "(Get-AppxPackage | Where-Object Name -in 'Microsoft.WinDbg','Microsoft.WinDbg.Fast'," \
              "'Microsoft.WinDbg.Slow','Microsoft.TimeTravelDebugging').InstallLocation"
    try:
        output = subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        output = ""
    for package in output.splitlines():
        package = package.strip()
        for folder in (package, os.path.join(package, "amd64", "ttd")):
            if package and has_dlls(folder):
                return folder
    raise ReplayError("Couldn't find %s. Install WinDbg from https://aka.ms/windbg/download, or copy both files to %s"
                      % (" and ".join(DLLS), TOOL_DIR))


def run(recording, module, timestamp, image_size, registers, on_progress=lambda percent: True):
    """
    :param registers: {offset of an instruction in the image: the register to read before it runs}
    :param on_progress: Called with the percent that was replayed. Returns False to cancel
    :return: ({offset of the instruction: set of values, as offsets in the image},
              {offset of the instruction: set of other modules that it had values from}), None if it was canceled
    """
    if sys.platform != "win32":
        raise ReplayError("Recordings can only be read on Windows")
    if not os.path.isfile(TOOL):
        raise ReplayError("%s is missing. See \"Using a TTD recording\" in the README" % TOOL)
    dll_folder = find_replay_dlls()
    with tempfile.TemporaryDirectory(prefix="virtuailor") as folder:
        if dll_folder != TOOL_DIR:
            # Windows doesn't let other programs load DLLs from an installed package's folder, only read them
            for dll in DLLS:
                shutil.copyfile(os.path.join(dll_folder, dll), os.path.join(folder, dll))
        env = dict(os.environ, PATH=folder + os.pathsep + os.environ.get("PATH", ""))
        calls, results = os.path.join(folder, "calls.txt"), os.path.join(folder, "results.txt")
        write_calls(calls, module, timestamp, image_size, registers)
        with open(os.path.join(folder, "errors.txt"), "w+", errors="replace") as errors:
            process = subprocess.Popen([TOOL, recording, calls, results], env=env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=errors, text=True, creationflags=NO_WINDOW)
            with process:
                for line in process.stdout:
                    if line.startswith("progress ") and not on_progress(int(line.split()[1])):
                        process.kill()
                        return None
            if process.returncode != 0:
                errors.seek(0)
                raise ReplayError(errors.read().strip() or "VirtuailorTrace.exe failed with code 0x%x"
                                  % (process.returncode & 0xffffffff))
        return read_results(results)


def write_calls(path, module, timestamp, image_size, registers):
    with open(path, "w", encoding="utf-8") as f:
        f.write("%s\t%x\t%x\n" % (module, timestamp, image_size))
        for offset, register in sorted(registers.items()):
            f.write("%x\t%s\n" % (offset, register))


def read_results(path):
    values, others = {}, {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            kind, offset, value = line.rstrip("\n").split("\t")
            if kind == "value":
                values.setdefault(int(offset, 16), set()).add(int(value, 16))
            else:
                others.setdefault(int(offset, 16), set()).add(value)
    return values, others
