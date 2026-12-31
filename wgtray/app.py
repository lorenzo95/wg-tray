"""Tray indicator, menu, state polling and tunnel actions."""

import logging
import os
import shutil
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, GdkPixbuf

from . import conf, config, dialogs, killswitch, routes, wgquick
from .editor import EditorWindow

log = logging.getLogger(__name__)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS_DIR = os.path.join(REPO_ROOT, "assets")

POLL_SECONDS = 3

def _has_resolvconf():
    """True if wg-quick can apply DNS= lines. sbin directories are often
    missing from a desktop session's PATH, so check explicit paths too."""
    if any(shutil.which(t) for t in ("resolvconf", "resolvectl")):
        return True
    return any(
        os.path.isfile(p) and os.access(p, os.X_OK)
        for p in ("/usr/sbin/resolvconf", "/sbin/resolvconf",
                  "/usr/bin/resolvectl", "/bin/resolvectl")
    )


def _load_indicator_ns():
    for ns in ("AyatanaAppIndicator3", "AppIndicator3"):
        try:
            gi.require_version(ns, "0.1")
            return getattr(__import__("gi.repository", fromlist=[ns]), ns)
        except (ValueError, ImportError):
            continue
    return None


class TrayApp:
    def __init__(self):
        config.ensure_dirs()
        self.store = config.Store()
        self.settings = config.Settings()
        self.active = set()
        self.busy = set()
        self._launch_done = {}
        self._launch_result = {}
        self._counters = {}
        self._endpoint_cache = {}
        self._tunnel_items = {}
        self._rates = {}
        self._names_cache = None
        self._updating_menu = False
        self._menu = None
        self._dns_warned = False
        self.indicator = None
        self.status_icon = None

        ns = _load_indicator_ns()
        if ns is not None:
            self.indicator = ns.Indicator.new(
                "wg-tray", "wg-tray-inactive",
                ns.IndicatorCategory.APPLICATION_STATUS,
            )
            self.indicator.set_icon_theme_path(ASSETS_DIR)
            self.indicator.set_status(ns.IndicatorStatus.ACTIVE)
            self.indicator.set_title("wg-tray")
        else:
            log.info("AppIndicator not available; using Gtk.StatusIcon fallback")
            self.status_icon = Gtk.StatusIcon()
            self.status_icon.connect("popup-menu", self._popup_menu)
            self.status_icon.connect("activate", self._popup_menu)

        self.refresh()
        GLib.timeout_add_seconds(POLL_SECONDS, self._poll)
        GLib.idle_add(self._on_startup)

    # ---------- state ----------

    def refresh(self):
        self.active = set(wgquick.active_interfaces())
        names = self.store.list()
        self._names_cache = names
        self._update_icon()
        self._rebuild_menu()
        self._update_stats_labels()
        self._sample_counters()

    def _poll(self):
        active = set(wgquick.active_interfaces())
        for n in self.active - active:
            if n not in self.busy and self.settings.tunnel(n)["kill_switch"]:
                dialogs.info(
                    None,
                    "Tunnel '%s' dropped.\n\nIts kill switch is still active: "
                    "non-tunnel traffic is blocked. Reconnect the tunnel or "
                    "disable its kill switch to unblock." % n,
                )
        names = self.store.list()
        changed = active != self.active or names != self._names_cache
        self.active = active
        self._names_cache = names
        self._update_stats_labels()
        self._sample_counters()
        if changed:
            self._rebuild_menu()
        self._update_icon()
        return True

    def _tooltip(self):
        if self.active:
            return "\n\n".join(self._tunnel_info(n) for n in sorted(self.active))
        return "WireGuard: no tunnel active"

    def _update_icon(self):
        active = bool(self.active)
        if self.indicator is not None:
            icon = "wg-tray-active" if active else "wg-tray-inactive"
            self.indicator.set_icon_full(icon, self._tooltip())
        elif self.status_icon is not None:
            path = os.path.join(
                ASSETS_DIR, "wg-tray-active.svg" if active else "wg-tray-inactive.svg"
            )
            try:
                pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_size(path, 22, 22)
                self.status_icon.set_from_pixbuf(pixbuf)
            except GLib.Error:
                self.status_icon.set_from_icon_name(
                    "network-vpn" if active else "network-offline"
                )
            self.status_icon.set_tooltip_text(self._tooltip())

    def _update_stats_labels(self):
        """Live RX/TX *rates* in the tunnel item labels, updated in place so
        an open panel menu refreshes without closing. dbusmenu carries label
        changes but not item tooltips, hence stats in the label itself.
        Cumulative totals live in Connection info / the icon tooltip."""
        for name, item in self._tunnel_items.items():
            label = name
            if name in self.active:
                stats = wgquick.interface_stats(name)
                prev = self._counters.get(name)
                if stats and prev:
                    dt = time.monotonic() - prev[0]
                    if dt >= 1:
                        drx = max(0, stats["rx_bytes"] - prev[1]["rx_bytes"]) / dt
                        dtx = max(0, stats["tx_bytes"] - prev[1]["tx_bytes"]) / dt
                        self._rates[name] = (drx, dtx)
                rate = self._rates.get(name)
                if rate:
                    label = "%s  ↓%s/s ↑%s/s" % (
                        name,
                        wgquick.human_bytes_short(rate[0]),
                        wgquick.human_bytes_short(rate[1]),
                    )
            else:
                self._rates.pop(name, None)
            if item.get_label() != label:
                item.set_label(label)

    def _sample_counters(self):
        now = time.monotonic()
        for name in self.active:
            stats = wgquick.interface_stats(name)
            if stats is not None:
                self._counters[name] = (now, stats)
        for name in list(self._counters):
            if name not in self.active:
                del self._counters[name]

    def _resolve_bg(self, name, host):
        self._endpoint_cache[(name, host)] = routes.resolve_host_all(host)

    def _tunnel_info(self, name):
        """Root-free troubleshooting summary (sysfs counters + config)."""
        up = name in self.active
        lines = ["%s — %s" % (name, "UP" if up else "down")]
        entry = self.settings.tunnel(name)
        try:
            text = self.store.read(name)
        except (OSError, conf.ConfError):
            text = ""
        if up:
            stats = wgquick.interface_stats(name)
            if stats:
                lines.append("in:  %s (%d packets)"
                             % (wgquick.human_bytes(stats["rx_bytes"]), stats["rx_packets"]))
                lines.append("out: %s (%d packets)"
                             % (wgquick.human_bytes(stats["tx_bytes"]), stats["tx_packets"]))
                rate = self._rates.get(name)
                if rate:
                    lines.append("rate: in %s/s · out %s/s"
                                 % (wgquick.human_bytes(rate[0]), wgquick.human_bytes(rate[1])))
        if text:
            for ep in conf.get_endpoints(text):
                lines.append("endpoint: %s" % ep)
                parsed = routes.parse_endpoint(ep)
                if not parsed:
                    continue
                host = parsed[0]
                ips = self._endpoint_cache.get((name, host))
                if ips is None:
                    self._endpoint_cache[(name, host)] = []  # resolution pending
                    threading.Thread(
                        target=self._resolve_bg, args=(name, host), daemon=True
                    ).start()
                elif ips:
                    lines.append("  → " + ", ".join(ips))
            addrs = conf.get_addresses(text)
            if addrs:
                lines.append("tunnel addresses: " + ", ".join(addrs))
            dns = conf.get_dns(text)
            if entry["local_dns"]:
                dns_desc = "local (system)"
            elif dns:
                dns_desc = "tunnel (" + ", ".join(dns) + ")"
            else:
                dns_desc = "none"
            lines.append("mode: %s · DNS: %s" % (entry["mode"], dns_desc))
            if entry["kill_switch"]:
                lines.append("kill switch: on (%s)"
                             % ("engaged" if up else "arms on activation"))
        elif up:
            lines.append("(interface not managed by wg-tray)")
        return "\n".join(lines)

    def _on_item_tooltip(self, widget, x, y, keyboard, tooltip, name):
        tooltip.set_text(self._tunnel_info(name))
        return True

    # ---------- menu ----------

    def _popup_menu(self, icon, button=0, time=0):
        if self._menu is None:
            return
        if hasattr(self._menu, "popup_at_pointer"):
            # GTK >= 3.22: open at the pointer directly. The old path queried
            # the tray icon geometry synchronously over X, which stalled
            # left-clicks for ~a second under XFCE's XEmbed systray.
            self._menu.popup_at_pointer(None)
        else:
            self._menu.popup(
                None, None, Gtk.StatusIcon.position_menu, icon, button,
                Gtk.get_current_event_time(),
            )

    def _rebuild_menu(self):
        menu = Gtk.Menu()
        self._tunnel_items = {}
        self._updating_menu = True
        names = self._names_cache if self._names_cache is not None else self.store.list()

        if not names:
            empty = Gtk.MenuItem(label="No tunnels yet — add one below")
            empty.set_sensitive(False)
            menu.append(empty)
        for name in names:
            item = Gtk.CheckMenuItem(label=name)
            item.set_active(name in self.active)
            item.set_sensitive(name not in self.busy)
            item.connect("toggled", self._on_toggle, name)
            self._wire_keep_open(item)
            item.set_has_tooltip(True)
            item.connect("query-tooltip", self._on_item_tooltip, name)
            menu.append(item)
            self._tunnel_items[name] = item

        if names:
            menu.append(Gtk.SeparatorMenuItem())
            manage = Gtk.MenuItem(label="Manage tunnels")
            manage.set_submenu(self._manage_submenu(names))
            menu.append(manage)

        menu.append(Gtk.SeparatorMenuItem())
        for label, handler in (
            ("Add Tunnel…", lambda *_: self._add_tunnel()),
            ("Add WARP Tunnel…", lambda *_: self._add_warp()),
            ("Import…", lambda *_: self._import()),
            ("Export All (zip)…", lambda *_: dialogs.export_all(None, self.store)),
            ("Status…", lambda *_: self._status()),
        ):
            item = Gtk.MenuItem(label=label)
            item.connect("activate", handler)
            menu.append(item)

        menu.append(Gtk.SeparatorMenuItem())
        autostart = Gtk.CheckMenuItem(label="Autostart on login")
        autostart.set_active(config.autostart_enabled())
        autostart.connect("toggled", self._on_autostart)
        self._wire_keep_open(autostart)
        menu.append(autostart)
        quit_item = Gtk.MenuItem(label="Quit")
        quit_item.connect("activate", lambda *_: Gtk.main_quit())
        menu.append(quit_item)

        menu.show_all()
        self._updating_menu = False
        self._menu = menu
        if self.indicator is not None:
            self.indicator.set_menu(menu)

    def _manage_submenu(self, names):
        submenu = Gtk.Menu()
        for name in names:
            item = Gtk.MenuItem(label=name)
            item.set_submenu(self._tunnel_submenu(name))
            submenu.append(item)
        return submenu

    def _tunnel_submenu(self, name):
        entry = self.settings.tunnel(name)
        submenu = Gtk.Menu()

        settings_item = Gtk.MenuItem(label="Settings…")
        settings_item.connect(
            "activate",
            lambda *_: dialogs.tunnel_settings(
                None, name, self.settings,
                lambda k, v: self._setting_changed(name, k, v),
                lambda: dialogs.edit_bypass(None, name, self.settings),
                lambda: self._restart_tunnel(name),
            ),
        )
        submenu.append(settings_item)
        edit = Gtk.MenuItem(label="Edit…")
        edit.connect("activate", lambda *_: self._edit(name))
        submenu.append(edit)
        info = Gtk.MenuItem(label="Connection info…")
        info.connect(
            "activate",
            lambda *_: dialogs.show_status(
                None, self._tunnel_info(name), title="Connection info: %s" % name
            ),
        )
        submenu.append(info)
        submenu.append(Gtk.SeparatorMenuItem())

        mode_item = Gtk.MenuItem(label="Routing mode")
        mode_menu = Gtk.Menu()
        full = Gtk.RadioMenuItem.new_with_label(None, "Full tunnel")
        split = Gtk.RadioMenuItem.new_with_label_from_widget(full, "Split tunnel (keep LAN)")
        (split if entry["mode"] == "split" else full).set_active(True)
        full.connect("toggled", self._on_mode, name, "full")
        self._wire_keep_open(full)
        split.connect("toggled", self._on_mode, name, "split")
        self._wire_keep_open(split)
        mode_menu.append(full)
        mode_menu.append(split)
        mode_item.set_submenu(mode_menu)
        submenu.append(mode_item)

        bypass = Gtk.MenuItem(label="Bypass routes…")
        bypass.connect("activate", lambda *_: dialogs.edit_bypass(None, name, self.settings))
        submenu.append(bypass)

        local_dns = Gtk.CheckMenuItem(label="Use local DNS (skip tunnel DNS)")
        local_dns.set_active(bool(entry["local_dns"]))
        local_dns.connect("toggled", self._on_local_dns, name)
        self._wire_keep_open(local_dns)
        submenu.append(local_dns)
        ks = Gtk.CheckMenuItem(label="Kill switch (block non-tunnel traffic)")
        ks.set_active(bool(entry["kill_switch"]))
        ks.connect("toggled", self._on_kill_switch, name)
        self._wire_keep_open(ks)
        submenu.append(ks)

        launch = Gtk.CheckMenuItem(label="Connect on app launch")
        launch.set_active(bool(entry["connect_on_launch"]))
        launch.connect("toggled", self._on_connect_on_launch, name)
        self._wire_keep_open(launch)
        submenu.append(launch)

        submenu.append(Gtk.SeparatorMenuItem())
        dup = Gtk.MenuItem(label="Duplicate…")
        dup.connect("activate", lambda *_: self._duplicate(name))
        submenu.append(dup)
        export = Gtk.MenuItem(label="Export…")
        export.connect("activate", lambda *_: dialogs.export_one(None, self.store, name))
        submenu.append(export)
        if shutil.which("qrencode"):
            qr = Gtk.MenuItem(label="Show QR code…")
            qr.connect("activate", lambda *_: dialogs.show_qr(None, self.store, name))
            submenu.append(qr)
        delete = Gtk.MenuItem(label="Delete…")
        delete.connect("activate", lambda *_: self._delete(name))
        submenu.append(delete)
        return submenu

    def _wire_keep_open(self, item):
        """GTK fallback only: let clicks toggle without closing the menu."""
        if self.status_icon is not None:
            item.connect("button-release-event", self._keep_open_toggle)

    def _keep_open_toggle(self, item, event):
        if event.button != 1:
            return False
        if isinstance(item, Gtk.RadioMenuItem):
            item.set_active(True)
        else:
            item.set_active(not item.get_active())
        return True  # stop the default activate -> menu stays open

    def _restart_tunnel(self, name):
        """Down + up in ONE pkexec call, re-rendered with current settings.

        The old runtime conf drives PostDown, the freshly rendered one
        PostUp, so bypass routes stay symmetric across settings changes.
        """
        if name in self.busy:
            return
        self.busy.add(name)
        self._rebuild_menu()

        def work():
            try:
                old_path = os.path.join(config.RUNTIME_DIR, name + ".conf")
                if not os.path.isfile(old_path):
                    old_path, _ = self._render_runtime(name)
                new_path = os.path.join(config.RUNTIME_DIR, "restart", name + ".conf")
                new_path, warnings = self._render_runtime(name, dest=new_path)
                snippet, stdin, engaged, involved = self._ks_command(name, True)
                if name in self.active:
                    script = ('wg-quick down "%s" && wg-quick up "%s" && %s'
                              % (old_path, new_path, snippet))
                else:
                    script = 'wg-quick up "%s" && %s' % (new_path, snippet)
                result = wgquick.shell(script, stdin=stdin)
                log.info("restart %s rc=%d err=%r",
                         name, result.returncode, result.stderr.strip())
                if result.returncode == 0:
                    os.replace(new_path, old_path)
            except Exception as exc:
                GLib.idle_add(self._action_done, name, False, str(exc), [])
                return
            ok = result.returncode == 0
            message = "" if ok else wgquick.friendly_error(result)
            if ok and involved:
                killswitch.write_state(engaged)
            GLib.idle_add(self._action_done, name, ok, message, warnings)

        threading.Thread(target=work, daemon=True).start()

    def _setting_changed(self, name, key, value):
        """Apply a change from the Settings dialog; False = rejected."""
        if key == "kill_switch" and value and not killswitch.available():
            dialogs.info(
                None, "The kill switch needs nftables:\n\n  sudo apt install nftables"
            )
            return False
        self.settings.update(name, **{key: value})
        if key == "kill_switch" and name in self.active:
            self._apply_killswitch()
        self.refresh()
        return True

    # ---------- menu callbacks ----------

    def _on_toggle(self, item, name):
        if self._updating_menu:
            return
        desired_up = item.get_active()
        if desired_up == (name in self.active):
            # Programmatic sync (menu rebuild / dbusmenu state echo) or a
            # click on a stale item: nothing to change. A genuine click
            # always flips the check away from the real interface state.
            return
        if desired_up:
            self.activate(name)
        else:
            self.deactivate(name)

    def _on_mode(self, item, name, mode):
        if self._updating_menu or not item.get_active():
            return
        if self.settings.tunnel(name)["mode"] != mode:
            self.settings.update(name, mode=mode)
            if name in self.active:
                dialogs.info(
                    None,
                    "Mode saved. Deactivate and reactivate '%s' to apply it." % name,
                )

    def _on_connect_on_launch(self, item, name):
        if self._updating_menu:
            return
        self.settings.update(name, connect_on_launch=item.get_active())

    def _on_local_dns(self, item, name):
        if self._updating_menu:
            return
        self.settings.update(name, local_dns=item.get_active())
        if name in self.active:
            dialogs.info(
                None,
                "Saved. Deactivate and reactivate '%s' to apply the DNS change." % name,
            )

    def _on_autostart(self, item):
        if self._updating_menu:
            return
        try:
            config.set_autostart(item.get_active(), REPO_ROOT)
        except OSError as exc:
            dialogs.error(None, "Could not update autostart:\n%s" % exc)

    # ---------- actions ----------

    def _add_tunnel(self):
        EditorWindow(None, self.store, self.settings, on_saved=lambda *_: self.refresh())

    def _edit(self, name):
        EditorWindow(
            None, self.store, self.settings, name=name,
            on_saved=lambda *_: self.refresh(),
        )

    def _add_warp(self):
        dialog = dialogs.WarpDialog(
            None, self.store, self.settings, on_created=lambda *_: self.refresh()
        )
        dialog.run_and_create()

    def _import(self):
        imported = dialogs.import_tunnels(None, self.store)
        if imported:
            self.refresh()
            dialogs.info(None, "Imported: " + ", ".join(imported))

    def _duplicate(self, name):
        new_name = dialogs.ask_name(
            None, "Duplicate '%s'" % name, default=(name[:12] + "-copy"),
            taken=self.store.list(),
        )
        if new_name:
            try:
                self.store.duplicate(name, new_name)
                entry = self.settings.tunnel(name)
                self.settings.update(new_name, **entry)
                self.refresh()
            except (OSError, conf.ConfError) as exc:
                dialogs.error(None, str(exc))

    def _delete(self, name):
        if name in self.active:
            dialogs.error(None, "Deactivate '%s' before deleting it." % name)
            return
        if not dialogs.confirm(None, "Delete tunnel '%s'? This cannot be undone." % name):
            return
        try:
            self.store.delete(name)
            self.settings.forget(name)
            runtime = os.path.join(config.RUNTIME_DIR, name + ".conf")
            if os.path.isfile(runtime):
                os.unlink(runtime)
        except OSError as exc:
            dialogs.error(None, "Delete failed:\n%s" % exc)
        self.refresh()

    def _status(self):
        def work():
            result = wgquick.show()
            if result.returncode == 0:
                text = result.stdout.strip() or "No WireGuard interfaces are up."
                GLib.idle_add(dialogs.show_status, None, text)
            else:
                GLib.idle_add(dialogs.error, None, wgquick.friendly_error(result))
        threading.Thread(target=work, daemon=True).start()

    def _render_runtime(self, name, dest=None):
        """Build the activation config; returns (path, warnings)."""
        text = self.store.read(name)
        for ep in conf.get_endpoints(text):
            parsed = routes.parse_endpoint(ep)
            if parsed:
                self._endpoint_cache[(name, parsed[0])] = routes.resolve_host_all(parsed[0])
        conf.validate(text)
        entry = self.settings.tunnel(name)
        if entry["mode"] == "split":
            problems = routes.split_preflight(conf.get_endpoints(text))
            if problems:
                raise RuntimeError(
                    "Network not ready for split tunnel:\n\n"
                    + "\n".join(problems)
                    + "\n\nConnect to the network first, then try again."
                )
        if conf.has_dns(text) and not entry["local_dns"] and not _has_resolvconf():
            raise RuntimeError(
                "This tunnel has a DNS= line, but wg-quick needs 'resolvconf' "
                "to apply it and none was found.\n\n"
                "Fix:  sudo apt install openresolv\n"
                "Or enable 'Use local DNS' for this tunnel (or remove the DNS= line)."
            )
        up_cmds, down_cmds, warnings = routes.bypass_commands(
            conf.get_endpoints(text), entry["bypass"], entry["mode"]
        )
        runtime = conf.render_runtime(
            text, entry["mode"], up_cmds, down_cmds, strip_dns=entry["local_dns"]
        )
        path = dest or os.path.join(config.RUNTIME_DIR, name + ".conf")
        config.write_runtime(path, runtime)
        return path, warnings

    def activate(self, name):
        if name in self.busy:
            return
        self.busy.add(name)
        self._rebuild_menu()

        def work():
            try:
                path, warnings = self._render_runtime(name)
                snippet, stdin, engaged, involved = self._ks_command(name, True)
                result = wgquick.shell('wg-quick up "%s" && %s' % (path, snippet), stdin=stdin)
                log.info("wg-quick up rc=%d out=%r err=%r",
                         result.returncode, result.stdout.strip(), result.stderr.strip())
            except Exception as exc:
                GLib.idle_add(self._action_done, name, False, str(exc), [])
                return
            ok = result.returncode == 0
            message = "" if ok else wgquick.friendly_error(result)
            if ok and involved:
                killswitch.write_state(engaged)
            GLib.idle_add(self._action_done, name, ok, message, warnings)

        threading.Thread(target=work, daemon=True).start()

    def deactivate(self, name):
        if name in self.busy:
            return
        self.busy.add(name)
        self._rebuild_menu()

        def work():
            try:
                path = os.path.join(config.RUNTIME_DIR, name + ".conf")
                if not os.path.isfile(path):
                    # App restarted while the tunnel was up: re-render so
                    # PostDown matches the stored settings (best effort).
                    path, _ = self._render_runtime(name)
                snippet, stdin, engaged, involved = self._ks_command(name, False)
                result = wgquick.shell('wg-quick down "%s" && %s' % (path, snippet), stdin=stdin)
                log.info("wg-quick down rc=%d out=%r err=%r",
                         result.returncode, result.stdout.strip(), result.stderr.strip())
            except Exception as exc:
                GLib.idle_add(self._action_done, name, False, str(exc), [])
                return
            ok = result.returncode == 0
            message = "" if ok else wgquick.friendly_error(result)
            if ok and involved:
                killswitch.write_state(engaged)
            GLib.idle_add(self._action_done, name, ok, message, [])

        threading.Thread(target=work, daemon=True).start()

    def _action_done(self, name, ok, message, warnings):
        self.busy.discard(name)
        event = self._launch_done.pop(name, None)
        if event is not None:
            event.set()
        self._launch_result[name] = ok
        self.refresh()
        if not ok:
            dialogs.error(None, "Tunnel '%s':\n\n%s" % (name, message))
        elif warnings:
            dialogs.info(None, "Tunnel '%s' is up, with warnings:\n\n%s"
                         % (name, "\n".join(warnings)))
        return False

    # ---------- startup ----------

    def _ks_command(self, name, going_up):
        """nft snippet to chain after a successful wg-quick action, so the
        whole activation/deactivation costs a single polkit prompt."""
        active_after = (self.active | {name}) if going_up else (self.active - {name})
        engaged = {n for n in active_after if self.settings.tunnel(n)["kill_switch"]}
        involved = bool(engaged or killswitch.read_state())
        if not involved:
            return "true", None, engaged, False
        if not killswitch.available():
            raise RuntimeError(
                "The kill switch needs nftables:\n\n  sudo apt install nftables"
            )
        ruleset = None
        if engaged:
            v4, v6 = killswitch.bypass_sets(
                self.store, self.settings, engaged, active_after
            )
            ruleset = killswitch.build_ruleset(sorted(engaged), v4, v6)
        snippet, stdin = killswitch.apply_snippet(ruleset)
        return snippet, stdin, engaged, True

    def _apply_killswitch(self):
        """Recompute and apply the ruleset for the current active set."""
        def work():
            try:
                engaged = {n for n in self.active
                           if self.settings.tunnel(n)["kill_switch"]}
                ruleset = None
                if engaged:
                    if not killswitch.available():
                        raise RuntimeError(
                            "The kill switch needs nftables:\n\n"
                            "  sudo apt install nftables"
                        )
                    v4, v6 = killswitch.bypass_sets(
                        self.store, self.settings, engaged, self.active
                    )
                    ruleset = killswitch.build_ruleset(sorted(engaged), v4, v6)
                snippet, stdin = killswitch.apply_snippet(ruleset)
                result = wgquick.shell(snippet, stdin=stdin)
                if result.returncode != 0:
                    raise RuntimeError(wgquick.friendly_error(result))
                killswitch.write_state(engaged)
            except Exception as exc:
                GLib.idle_add(dialogs.error, None, "Kill switch:\n\n%s" % exc)
        threading.Thread(target=work, daemon=True).start()

    def _on_kill_switch(self, item, name):
        if self._updating_menu:
            return
        enable = item.get_active()
        if enable and not killswitch.available():
            dialogs.info(
                None, "The kill switch needs nftables:\n\n  sudo apt install nftables"
            )
            self._updating_menu = True
            item.set_active(False)
            self._updating_menu = False
            return
        self.settings.update(name, kill_switch=enable)
        if name in self.active:
            self._apply_killswitch()
        elif enable:
            dialogs.info(
                None, "Kill switch will engage when '%s' is activated." % name
            )

    def _reconcile_killswitch(self):
        """Crash/drop recovery: rules may still be blocking with tunnel down."""
        state = killswitch.read_state()
        orphan = [n for n in state if n not in self.active]
        if not orphan:
            return
        if not dialogs.confirm(
            None,
            "The kill switch is still blocking non-tunnel traffic because "
            "%s dropped while wg-tray was not running.\n\nUnblock now?"
            % ", ".join(orphan),
        ):
            return
        def work():
            engaged = [n for n in state
                       if n in self.active and self.settings.tunnel(n)["kill_switch"]]
            try:
                if engaged:
                    v4, v6 = killswitch.bypass_sets(
                        self.store, self.settings, set(engaged), self.active
                    )
                    ruleset = killswitch.build_ruleset(sorted(engaged), v4, v6)
                else:
                    ruleset = None
                snippet, stdin = killswitch.apply_snippet(ruleset)
                result = wgquick.shell(snippet, stdin=stdin)
                if result.returncode != 0:
                    raise RuntimeError(wgquick.friendly_error(result))
                killswitch.write_state(engaged)
            except Exception as exc:
                GLib.idle_add(dialogs.error, None, "Kill switch:\n\n%s" % exc)
        threading.Thread(target=work, daemon=True).start()

    def _on_startup(self):
        self._check_dns_support()
        self._reconcile_killswitch()
        launch = [n for n in self.store.list()
                  if self.settings.tunnel(n)["connect_on_launch"]]
        if launch:
            def work():
                # WiFi/DHCP can lag autologin: wait for a default route.
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline:
                    if routes.default_route_v4() or routes.default_route_v6():
                        break
                    time.sleep(2)
                for name in launch:  # sequential: one polkit prompt at a time
                    for attempt in range(3):
                        done = threading.Event()
                        self._launch_done[name] = done
                        self._launch_result.pop(name, None)
                        GLib.idle_add(self.activate, name)
                        done.wait(timeout=360)
                        if self._launch_result.get(name):
                            break
                        log.warning("launch activation of %s failed (attempt %d)",
                                    name, attempt + 1)
                        time.sleep(5)
            threading.Thread(target=work, daemon=True).start()
        return False

    def _check_dns_support(self):
        if self._dns_warned:
            return
        try:
            needs_dns = any(
                conf.has_dns(self.store.read(n))
                and not self.settings.tunnel(n)["local_dns"]
                for n in self.store.list()
            )
        except (OSError, conf.ConfError):
            needs_dns = False
        if not needs_dns:
            return
        if _has_resolvconf():
            return
        self._dns_warned = True
        dialogs.info(
            None,
            "One or more tunnels use a DNS= line, but no resolvconf/openresolv "
            "was found.\n\nwg-quick needs it to apply tunnel DNS:\n\n"
            "    sudo apt install openresolv\n\n"
            "Without it, activation may fail; you can also remove the DNS= line "
            "in the tunnel editor.",
        )

    def run(self):
        Gtk.main()