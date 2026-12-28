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
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok
                                             | QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def accept(self):
        try:
            self.get_range()
        except ValueError:
            QtWidgets.QMessageBox.warning(self, "Virtuailor", "The addresses must be hexadecimal numbers.")
            return
        super().accept()

    def get_range(self):
        return int(self.start_line.text(), 16), int(self.stop_line.text(), 16)


def ask_range(start, end):
    """
    :return: (start, end), None if the user canceled
    """
    dialog = VirtuailorBasicGUI(start, end)
    if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
        return dialog.get_range()
    return None
