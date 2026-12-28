import os
import sys

from PySide6 import QtWidgets


class VirtuailorBasicGUI(QtWidgets.QDialog):
    def __init__(self, start, end, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Virtuailor")
        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(QtWidgets.QLabel("Please choose an address range (in hex).\n\n"
                                          "To target the whole binary, leave both addresses as they are."))
        form = QtWidgets.QFormLayout()
        self.start_line = QtWidgets.QLineEdit("%x" % start)
        self.stop_line = QtWidgets.QLineEdit("%x" % end)
        form.addRow("Start Address:", self.start_line)
        form.addRow("End Address:", self.stop_line)
        layout.addLayout(form)

        self.trace = QtWidgets.QRadioButton("Learn from a Time Travel Debugging recording:")
        self.live = QtWidgets.QRadioButton("Add breakpoints, and learn from a live debugging session")
        recording_row = QtWidgets.QHBoxLayout()
        self.recording_line = QtWidgets.QLineEdit()
        self.recording_line.setPlaceholderText("Recording (.run)")
        self.browse_button = QtWidgets.QPushButton("Browse...")
        self.browse_button.setAutoDefault(False)
        self.browse_button.clicked.connect(self.browse)
        recording_row.addWidget(self.recording_line)
        recording_row.addWidget(self.browse_button)
        layout.addWidget(self.trace)
        layout.addLayout(recording_row)
        layout.addWidget(self.live)
        for widget in (self.recording_line, self.browse_button):
            widget.setEnabled(False)
            self.trace.toggled.connect(widget.setEnabled)
        can_import = sys.platform == "win32"
        self.trace.setEnabled(can_import)
        (self.trace if can_import else self.live).setChecked(True)
        if not can_import:
            self.trace.setToolTip("Only available in IDA for Windows")

        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok
                                             | QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def browse(self):
        path = QtWidgets.QFileDialog.getOpenFileName(self, "Choose a recording", self.recording_line.text(),
                                                     "Time Travel Debugging recordings (*.run)")[0]
        if path:
            self.recording_line.setText(os.path.normpath(path))

    def accept(self):
        try:
            self.get_options()
        except ValueError:
            QtWidgets.QMessageBox.warning(self, "Virtuailor", "The addresses must be hexadecimal numbers.")
            return
        if self.trace.isChecked() and not os.path.isfile(self.recording_line.text()):
            QtWidgets.QMessageBox.warning(self, "Virtuailor", "Please choose a recording (.run file).")
            return
        super().accept()

    def get_options(self):
        recording = self.recording_line.text() if self.trace.isChecked() else None
        return int(self.start_line.text(), 16), int(self.stop_line.text(), 16), recording


def ask_options(start, end):
    """
    :return: (start, end, the recording's path or None to use breakpoints), None if the user canceled
    """
    dialog = VirtuailorBasicGUI(start, end)
    if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
        return dialog.get_options()
    return None
