"""Dialogs: WARP one-click, bypass routes, import/export, status, QR."""

import ipaddress
import logging
import os
import shutil
import subprocess
import threading
import zipfile
from datetime import date

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, GdkPixbuf

from . import conf, config, warp

log = logging.getLogger(__name__)


def _message(parent, kind, text, buttons=Gtk.ButtonsType.OK):
    dialog = Gtk.MessageDialog(
        transient_for=parent, modal=True, message_type=kind, buttons=buttons, text=text
    )
    response = dialog.run()
    dialog.destroy()
    return response


def error(parent, text):
    _message(parent, Gtk.MessageType.ERROR, text)


def info(parent, text):
    _message(parent, Gtk.MessageType.INFO, text)


def confirm(parent, text):
    return _message(
        parent, Gtk.MessageType.QUESTION, text, Gtk.ButtonsType.YES_NO
    ) == Gtk.ResponseType.YES


def ask_name(parent, title, default="", taken=()):
    """Small name prompt with validation; returns a valid unused name or None."""
    dialog = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("OK", Gtk.ResponseType.OK)
    box = dialog.get_content_area()
    box.set_spacing(8)
    box.set_border_width(12)
    entry = Gtk.Entry()
    entry.set_text(default)
    entry.set_max_length(15)
    entry.set_activates_default(True)
    dialog.set_default_response(Gtk.ResponseType.OK)
    label = Gtk.Label(label="Name (1-15 chars: A-Z a-z 0-9 _ = + . -):", xalign=0)
    box.pack_start(label, False, False, 0)
    box.pack_start(entry, False, False, 0)
    dialog.show_all()
    while True:
        if dialog.run() != Gtk.ResponseType.OK:
            dialog.destroy()
            return None
        name = entry.get_text().strip()
        if not conf.valid_name(name):
            label.set_text("Invalid name. Use 1-15 chars: A-Z a-z 0-9 _ = + . -")
            continue
        if name in taken:
            label.set_text("'%s' already exists — pick another name." % name)
            continue
        dialog.destroy()
        return name


class WarpDialog(Gtk.Dialog):
    """One-click WARP tunnel: name + full/split + ToS acknowledgement."""

    def __init__(self, parent, store, settings, on_created=None):
        super().__init__(title="Add WARP Tunnel", transient_for=parent, modal=True)
        self.add_button("Cancel", Gtk.ResponseType.CANCEL)
        self.create_btn = self.add_button("Create", Gtk.ResponseType.OK)
        self.create_btn.get_style_context().add_class("suggested-action")
        self.store = store
        self.settings = settings
        self.on_created = on_created
        self.set_default_size(420, -1)

        box = self.get_content_area()
        box.set_spacing(10)
        box.set_border_width(12)

        box.pack_start(Gtk.Label(label="Tunnel name:", xalign=0), False, False, 0)
        self.name_entry = Gtk.Entry()
        self.name_entry.set_text("warp")
        self.name_entry.set_max_length(15)
        box.pack_start(self.name_entry, False, False, 0)

        box.pack_start(Gtk.Label(label="Routing mode:", xalign=0), False, False, 0)
        self.full_radio = Gtk.RadioButton.new_with_label(None, "Full tunnel (all traffic)")
        self.split_radio = Gtk.RadioButton.new_with_label_from_widget(
            self.full_radio, "Split tunnel (keep LAN / existing sessions)"
        )
        self.split_radio.set_active(True)
        box.pack_start(self.full_radio, False, False, 0)
        box.pack_start(self.split_radio, False, False, 0)

        self.tos_check = Gtk.CheckButton(
            label="I accept the Cloudflare WARP Terms of Service\n"
                  "(registering this device creates a free WARP account)"
        )
        box.pack_start(self.tos_check, False, False, 0)

        self.status_label = Gtk.Label(label="", xalign=0)
        self.status_label.set_line_wrap(True)
        box.pack_start(self.status_label, False, False, 0)
        self.spinner = Gtk.Spinner()
        box.pack_start(self.spinner, False, False, 0)

        self.tos_check.connect("toggled", self._update_sensitivity)
        self.name_entry.connect("changed", self._update_sensitivity)
        self._update_sensitivity()
        self.show_all()
        self.spinner.hide()

    def _update_sensitivity(self, *_):
        name = self.name_entry.get_text().strip()
        ok = self.tos_check.get_active() and conf.valid_name(name) \
            and not self.store.exists(name)
        self.create_btn.set_sensitive(ok)

    def run_and_create(self):
        """Show the dialog; on Create, register in a worker thread."""
        while True:
            response = self.run()
            if response != Gtk.ResponseType.OK:
                self.destroy()
                return
            name = self.name_entry.get_text().strip()
            mode = "split" if self.split_radio.get_active() else "full"
            self.create_btn.set_sensitive(False)
            self.name_entry.set_sensitive(False)
            self.tos_check.set_sensitive(False)
            self.full_radio.set_sensitive(False)
            self.split_radio.set_sensitive(False)
            self.status_label.set_text("Registering with Cloudflare WARP…")
            self.spinner.show()
            self.spinner.start()

            def work():
                try:
                    registration = warp.register(device_name=name)
                    text = warp.build_conf(registration)
                    conf.validate(text)
                    self.store.write(name, text)
                    self.settings.update(name, mode=mode)
                except Exception as exc:  # surfaced in the dialog
                    GLib.idle_add(self._failed, str(exc))
                    return
                GLib.idle_add(self._created, name)

            threading.Thread(target=work, daemon=True).start()
            return  # dialog stays open until the worker reports back

    def _failed(self, message):
        self.spinner.stop()
        self.spinner.hide()
        self.status_label.set_text("Failed: %s" % message)
        self.create_btn.set_sensitive(True)
        self.name_entry.set_sensitive(True)
        self.tos_check.set_sensitive(True)
        self.full_radio.set_sensitive(True)
        self.split_radio.set_sensitive(True)
        return False

    def _created(self, name):
        self.spinner.stop()
        if self.on_created:
            self.on_created(name)
        self.destroy()
        return False


def edit_bypass(parent, name, settings):
    """Per-tunnel bypass list: CIDRs routed via the original gateway."""
    entry = settings.tunnel(name)
    dialog = Gtk.Dialog(
        title="Bypass routes: %s" % name, transient_for=parent, modal=True
    )
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("Save", Gtk.ResponseType.OK)
    dialog.set_default_size(460, 320)
    box = dialog.get_content_area()
    box.set_spacing(8)
    box.set_border_width(12)
    hint = Gtk.Label(
        label="One IP or CIDR per line (e.g. 203.0.113.7 or 192.168.50.0/24).\n"
              "These always use the original gateway, outside the tunnel —\n"
              "useful for RDP/SSH peers when activating on a remote machine.\n"
              "Your directly-connected LAN is already excluded in split mode.",
        xalign=0,
    )
    hint.set_line_wrap(True)
    box.pack_start(hint, False, False, 0)
    buffer_ = Gtk.TextBuffer()
    buffer_.set_text("\n".join(entry["bypass"]))
    view = Gtk.TextView(buffer=buffer_)
    view.set_monospace(True)
    scroll = Gtk.ScrolledWindow()
    scroll.set_vexpand(True)
    scroll.add(view)
    box.pack_start(scroll, True, True, 0)
    dialog.show_all()
    while True:
        if dialog.run() != Gtk.ResponseType.OK:
            dialog.destroy()
            return
        text = buffer_.get_text(buffer_.get_start_iter(), buffer_.get_end_iter(), False)
        cidrs, bad = [], []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ipaddress.ip_network(line, strict=False)
            except ValueError:
                bad.append(line)
                continue
            cidrs.append(line)
        if bad:
            error(dialog, "Invalid entries:\n" + "\n".join(bad))
            continue
        settings.update(name, bypass=cidrs)
        dialog.destroy()
        return


def show_status(parent, text, title="WireGuard status"):
    dialog = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dialog.add_button("Close", Gtk.ResponseType.CLOSE)
    dialog.set_default_size(640, 480)
    box = dialog.get_content_area()
    box.set_border_width(12)
    buffer_ = Gtk.TextBuffer()
    buffer_.set_text(text)
    view = Gtk.TextView(buffer=buffer_)
    view.set_editable(False)
    view.set_monospace(True)
    scroll = Gtk.ScrolledWindow()
    scroll.set_vexpand(True)
    scroll.add(view)
    box.pack_start(scroll, True, True, 0)
    dialog.show_all()
    dialog.run()
    dialog.destroy()


def _unique_name(store, base):
    if not store.exists(base):
        return base
    for i in range(2, 100):
        candidate = "%s-%d" % (base[:13], i)
        if not store.exists(candidate):
            return candidate
    return base


def _import_one(parent, store, name, text):
    """Validate + write one imported config; handles name collisions."""
    if not conf.valid_name(name):
        error(parent, "Skipped '%s': not a valid tunnel name." % name)
        return False
    try:
        conf.validate(text)
    except conf.ConfError as exc:
        error(parent, "Skipped '%s':\n%s" % (name, exc))
        return False
    if store.exists(name):
        suggested = _unique_name(store, name)
        new_name = ask_name(
            parent, "Tunnel '%s' already exists" % name, default=suggested,
            taken=store.list(),
        )
        if new_name is None:
            return False
        name = new_name
    store.write(name, text)
    return True


def import_tunnels(parent, store):
    """Import .conf files and .zip archives. Returns imported names."""
    dialog = Gtk.FileChooserDialog(
        title="Import tunnels", transient_for=parent,
        action=Gtk.FileChooserAction.OPEN,
    )
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("Import", Gtk.ResponseType.OK)
    dialog.set_select_multiple(True)
    for title, pattern in (("WireGuard configs (*.conf, *.zip)", ("*.conf", "*.zip")),
                           ("All files", ("*",))):
        filt = Gtk.FileFilter()
        filt.set_name(title)
        for pat in pattern:
            filt.add_pattern(pat)
        dialog.add_filter(filt)
    if dialog.run() != Gtk.ResponseType.OK:
        dialog.destroy()
        return []
    paths = dialog.get_filenames()
    dialog.destroy()

    imported = []
    for path in paths:
        try:
            if path.lower().endswith(".zip"):
                with zipfile.ZipFile(path) as archive:
                    for info in archive.infolist():
                        if info.is_dir() or not info.filename.lower().endswith(".conf"):
                            continue
                        name = os.path.basename(info.filename)[:-5]
                        text = archive.read(info).decode("utf-8", "replace")
                        if _import_one(parent, store, name, text):
                            imported.append(name)
            else:
                name = os.path.basename(path)
                if name.lower().endswith(".conf"):
                    name = name[:-5]
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
                if _import_one(parent, store, name, text):
                    imported.append(name)
        except (OSError, zipfile.BadZipFile, KeyError) as exc:
            error(parent, "Could not import %s:\n%s" % (os.path.basename(path), exc))
    return imported


def _save_chooser(parent, title, default_name):
    dialog = Gtk.FileChooserDialog(
        title=title, transient_for=parent, action=Gtk.FileChooserAction.SAVE
    )
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("Save", Gtk.ResponseType.OK)
    dialog.set_current_name(default_name)
    dialog.set_do_overwrite_confirmation(True)
    path = None
    if dialog.run() == Gtk.ResponseType.OK:
        path = dialog.get_filename()
    dialog.destroy()
    return path


def export_all(parent, store):
    names = store.list()
    if not names:
        info(parent, "There are no tunnels to export.")
        return
    if not confirm(
        parent,
        "The zip will contain PRIVATE KEYS for all %d tunnel(s).\n"
        "Store it somewhere safe. Continue?" % len(names),
    ):
        return
    path = _save_chooser(
        parent, "Export all tunnels", "wg-tunnels-%s.zip" % date.today().isoformat()
    )
    if not path:
        return
    try:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in names:
                archive.write(store.path(name), arcname=name + ".conf")
        os.chmod(path, 0o600)
    except OSError as exc:
        error(parent, "Export failed:\n%s" % exc)
        return
    info(parent, "Exported %d tunnel(s) to:\n%s" % (len(names), path))


def export_one(parent, store, name):
    if not confirm(
        parent,
        "The exported file contains the PRIVATE KEY of '%s'.\n"
        "Store it somewhere safe. Continue?" % name,
    ):
        return
    path = _save_chooser(parent, "Export tunnel '%s'" % name, name + ".conf")
    if not path:
        return
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(store.read(name))
        os.chmod(path, 0o600)
    except OSError as exc:
        error(parent, "Export failed:\n%s" % exc)


def show_qr(parent, store, name):
    """Render the config as a QR code for the WireGuard mobile app."""
    if not shutil.which("qrencode"):
        info(parent, "Install 'qrencode' to use QR export:\n\nsudo apt install qrencode")
        return
    png_path = os.path.join(config.CACHE_DIR, "qr-%s.png" % name)
    try:
        result = subprocess.run(
            ["qrencode", "-t", "PNG", "-s", "6", "-m", "2", "-o", png_path],
            input=store.read(name), capture_output=True, text=True, timeout=15,
        )
        if result.returncode != 0:
            error(parent, "qrencode failed:\n%s" % result.stderr.strip())
            return
        pixbuf = GdkPixbuf.Pixbuf.new_from_file(png_path)
    except (OSError, subprocess.TimeoutExpired, GLib.Error) as exc:
        error(parent, "QR generation failed:\n%s" % exc)
        return
    dialog = Gtk.Dialog(
        title="QR: %s (contains private key!)" % name, transient_for=parent, modal=True
    )
    dialog.add_button("Close", Gtk.ResponseType.CLOSE)
    image = Gtk.Image.new_from_pixbuf(pixbuf)
    dialog.get_content_area().pack_start(image, True, True, 8)
    dialog.show_all()
    dialog.run()
    dialog.destroy()
    try:
        os.unlink(png_path)
    except OSError:
        pass


def tunnel_settings(parent, name, settings, on_change, on_bypass, on_restart=None):
    """Persistent per-tunnel settings dialog.

    Panel-rendered AppIndicator menus close on every item activation and
    the app cannot override that; this dialog lets several options be
    flipped in one place without reopening the tray menu each time.
    on_change(key, value) returns False if the change was rejected.
    """
    entry = settings.tunnel(name)
    dialog = Gtk.Dialog(
        title="Settings: %s" % name, transient_for=parent, modal=True
    )
    dialog.add_button("Close", Gtk.ResponseType.CLOSE)
    dialog.set_default_size(400, -1)
    box = dialog.get_content_area()
    box.set_spacing(8)
    box.set_border_width(12)
    guard = {"busy": True}

    box.pack_start(Gtk.Label(label="Routing mode:", xalign=0), False, False, 0)
    full = Gtk.RadioButton.new_with_label(None, "Full tunnel")
    split = Gtk.RadioButton.new_with_label_from_widget(full, "Split tunnel (keep LAN)")
    (split if entry["mode"] == "split" else full).set_active(True)

    def mode_cb(widget):
        if guard["busy"] or not widget.get_active():
            return
        on_change("mode", "split" if widget is split else "full")

    full.connect("toggled", mode_cb)
    split.connect("toggled", mode_cb)
    box.pack_start(full, False, False, 0)
    box.pack_start(split, False, False, 0)

    for key, label in (
        ("local_dns", "Use local DNS (skip tunnel DNS)"),
        ("kill_switch", "Kill switch (block non-tunnel traffic)"),
        ("connect_on_launch", "Connect on app launch"),
    ):
        check = Gtk.CheckButton(label=label)
        check.set_active(bool(entry[key]))

        def check_cb(widget, k=key):
            if guard["busy"]:
                return
            if not on_change(k, widget.get_active()):
                guard["busy"] = True
                widget.set_active(not widget.get_active())
                guard["busy"] = False

        check.connect("toggled", check_cb)
        box.pack_start(check, False, False, 0)

    bypass_btn = Gtk.Button(label="Bypass routes…")
    bypass_btn.connect("clicked", lambda *_: on_bypass())
    box.pack_start(bypass_btn, False, False, 0)
    if on_restart is not None:
        restart_btn = Gtk.Button(label="Restart tunnel (off → on)")
        restart_btn.connect("clicked", lambda *_: on_restart())
        box.pack_start(restart_btn, False, False, 0)

    hint = Gtk.Label(
        label="Mode and DNS changes apply on next activation — or press\n"
              "Restart tunnel. The kill switch applies immediately.",
        xalign=0,
    )
    hint.set_line_wrap(True)
    hint.get_style_context().add_class("dim-label")
    box.pack_start(hint, False, False, 0)

    guard["busy"] = False
    dialog.show_all()
    dialog.run()
    dialog.destroy()