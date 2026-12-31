"""Entry point: python3 -m wgtray"""

import fcntl
import logging
import shutil
import sys

from . import config


def main():
    config.ensure_dirs()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler(config.LOG_PATH),
            logging.StreamHandler(),
        ],
    )
    log = logging.getLogger("wgtray")

    missing = [tool for tool in ("wg", "wg-quick", "pkexec", "ip")
               if not shutil.which(tool)]
    if missing:
        message = (
            "wg-tray is missing required tools: %s\n\n"
            "Install them with:\n"
            "  sudo apt install wireguard-tools iproute2 polkitd pkexec\n"
            "  (Debian 11 / older: policykit-1 instead of polkitd pkexec)"
            % ", ".join(missing)
        )
        log.error(message)
        try:
            import gi
            gi.require_version("Gtk", "3.0")
            from gi.repository import Gtk
            dialog = Gtk.MessageDialog(
                modal=True, message_type=Gtk.MessageType.ERROR,
                buttons=Gtk.ButtonsType.OK, text=message,
            )
            dialog.run()
            dialog.destroy()
        except Exception:
            print(message, file=sys.stderr)
        return 1

    lock = open(config.LOCK_PATH, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log.info("wg-tray is already running; exiting.")
        return 0

    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk

    from .app import TrayApp

    app = TrayApp()
    try:
        app.run()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())