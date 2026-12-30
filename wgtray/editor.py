"""Windows-app style tunnel editor: one text box, no wizard."""

import logging

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib, Pango

from . import conf, dialogs, keys

log = logging.getLogger(__name__)

_MONO_CSS = b"textview, textview text { font-family: monospace; font-size: 11pt; }"


class EditorWindow(Gtk.Window):
    """Create (name=None) or edit an existing tunnel.

    New tunnels start from a complete template with a freshly generated
    keypair; the derived public key is shown read-only with a Copy button,
    like the official Windows app.
    """

    def __init__(self, parent, store, settings, name=None, on_saved=None):
        super().__init__(title="Add Tunnel" if name is None else "Edit Tunnel: %s" % name)
        self.set_transient_for(parent)
        self.set_default_size(660, 560)
        self.set_border_width(12)
        self.store = store
        self.settings = settings
        self.original_name = name
        self.on_saved = on_saved
        self._pubkey_timer = None

        grid = Gtk.Grid(row_spacing=8, column_spacing=8)
        self.add(grid)

        grid.attach(Gtk.Label(label="Name:", xalign=0), 0, 0, 1, 1)
        self.name_entry = Gtk.Entry()
        self.name_entry.set_hexpand(True)
        self.name_entry.set_max_length(15)
        self.name_entry.set_placeholder_text("1-15 chars: A-Z a-z 0-9 _ = + . -")
        if name:
            self.name_entry.set_text(name)
        grid.attach(self.name_entry, 1, 0, 2, 1)

        grid.attach(Gtk.Label(label="Public key:", xalign=0), 0, 1, 1, 1)
        self.pubkey_entry = Gtk.Entry()
        self.pubkey_entry.set_editable(False)
        self.pubkey_entry.set_hexpand(True)
        grid.attach(self.pubkey_entry, 1, 1, 1, 1)
        copy_btn = Gtk.Button(label="Copy")
        copy_btn.connect("clicked", self._copy_pubkey)
        grid.attach(copy_btn, 2, 1, 1, 1)

        self.buffer = Gtk.TextBuffer()
        if name is not None:
            text = store.read(name)
        else:
            try:
                priv, pub = keys.generate_keypair()
            except keys.KeysError as exc:
                dialogs.error(parent, str(exc))
                priv, pub = "", ""
            text = conf.template(priv, pub)
        self.buffer.set_text(text)
        self.buffer.connect("changed", self._schedule_pubkey_update)

        view = Gtk.TextView(buffer=self.buffer)
        view.set_monospace(True)
        view.set_wrap_mode(Gtk.WrapMode.NONE)
        css = Gtk.CssProvider()
        css.load_from_data(_MONO_CSS)
        view.get_style_context().add_provider(css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        scroll = Gtk.ScrolledWindow()
        scroll.set_hexpand(True)
        scroll.set_vexpand(True)
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.add(view)
        grid.attach(scroll, 0, 2, 3, 1)

        hint = Gtk.Label(
            label="Mode (full/split) and bypass routes are set from the tray menu; "
                  "they never modify this file.",
            xalign=0,
        )
        hint.set_line_wrap(True)
        hint.get_style_context().add_class("dim-label")
        grid.attach(hint, 0, 3, 3, 1)

        buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.destroy())
        save = Gtk.Button(label="Save")
        save.get_style_context().add_class("suggested-action")
        save.connect("clicked", self._save)
        buttons.pack_start(cancel, False, False, 0)
        buttons.pack_start(save, False, False, 0)
        grid.attach(buttons, 0, 4, 3, 1)

        self._update_pubkey()
        self.show_all()

    def _copy_pubkey(self, *_):
        text = self.pubkey_entry.get_text()
        if text:
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)

    def _schedule_pubkey_update(self, *_):
        if self._pubkey_timer:
            GLib.source_remove(self._pubkey_timer)
        self._pubkey_timer = GLib.timeout_add(400, self._update_pubkey)

    def _update_pubkey(self):
        self._pubkey_timer = None
        text = self.buffer.get_text(
            self.buffer.get_start_iter(), self.buffer.get_end_iter(), False
        )
        priv = None
        try:
            priv = conf.get_private_key(text)
        except conf.ConfError:
            pass
        if priv:
            try:
                self.pubkey_entry.set_text(keys.pubkey(priv))
                return False
            except keys.KeysError:
                pass
        self.pubkey_entry.set_text("")
        return False

    def _text(self):
        return self.buffer.get_text(
            self.buffer.get_start_iter(), self.buffer.get_end_iter(), False
        )

    def _save(self, *_):
        name = self.name_entry.get_text().strip()
        try:
            conf.check_name(name)
        except conf.ConfError as exc:
            dialogs.error(self, str(exc))
            return
        if name != self.original_name and self.store.exists(name):
            dialogs.error(self, "A tunnel named '%s' already exists." % name)
            return
        text = self._text()
        try:
            conf.validate(text)
        except conf.ConfError as exc:
            dialogs.error(self, "Config is not valid:\n\n%s" % exc)
            return
        try:
            if self.original_name and name != self.original_name:
                self.store.delete(self.original_name)
                self.settings.rename(self.original_name, name)
            self.store.write(name, text)
        except OSError as exc:
            dialogs.error(self, "Could not save tunnel:\n%s" % exc)
            return
        if self.on_saved:
            self.on_saved(name)
        self.destroy()