"""GUI entry point:  python -m doubaj.app   (DOUBAJ_Antivirus.exe in the frozen build)."""
from __future__ import annotations

import sys


def main() -> int:
    from PySide6.QtWidgets import QApplication

    from doubaj.core.config import AppPaths, default_data_dir
    from doubaj.core.services import AppService
    from doubaj.interface.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("DOUBAJ ANTIVIRUS")
    app.setQuitOnLastWindowClosed(True)
    svc = AppService(AppPaths(default_data_dir()))
    win = MainWindow(svc)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
