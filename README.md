# wg-tray

A WireGuard tray app for **MX Linux XFCE** (and other GTK/X11 desktops), in the
spirit of the official Windows client:

- Tray indicator: **gray shield** = no tunnel up, **green shield** = at least one up.
- Left-click the tray icon → list of your tunnels (`.conf` files). Click a tunnel
  to toggle it; **pkexec prompts for your password on up/down** — by design.
- **Add Tunnel…** opens a plain editor (no wizard) pre-filled with a fresh
  keypair, address, peer skeleton — like the Windows app. Your public key is
  shown read-only with a Copy button.
- **Add WARP Tunnel…**: one-click Cloudflare WARP tunnel, a native reimplementation
  of [lanrat/wireguard-warp-generator](https://github.com/lanrat/wireguard-warp-generator).
  Asks only for a name and full/split mode (plus a one-time ToS acknowledgement).
- **Full / split tunnel** per tunnel, switchable from the menu.
- **Bypass routes** per tunnel (keep RDP/SSH peers reachable on a remote VM).
- **Use local DNS** per tunnel — keep your system/LAN resolvers instead of the
  tunnel's `DNS=` servers.
- **Live connection info**: active tunnels show live RX/TX rates right in
  the menu label (e.g. `warpinator ↓220K/s ↑20K/s`), updated every 3 s without
  closing the menu. Hover the tray icon — or open Manage tunnels →
  *Connection info…* — for cumulative totals, packets, endpoint IPs (v4/v6),
  addresses, mode and DNS choice. All read without root. (Panel-rendered
  AppIndicator menus can't carry item tooltips, hence the inline labels.)
- **Kill switch** per tunnel (needs `nftables`): one atomic inet-family ruleset
  for IPv4+IPv6 blocks everything outside the tunnel, LAN and bypasses;
  fail-closed on unexpected drops.
- **Settings…** dialog per tunnel: flip mode / local DNS / kill switch /
  connect-on-launch in one place, plus a **Restart tunnel** button (down+up
  in a single pkexec call, re-rendered with the new settings). Panel-rendered
  AppIndicator menus close on every item click (the panel owns that menu);
  with the GTK StatusIcon fallback, checkbox clicks keep the menu open.
- Import `.conf` / `.zip`, **Export All** as zip, per-tunnel export, optional
  QR code for the phone app (`qrencode`), duplicate, rename, delete,
  connect-on-app-launch, autostart-on-login, handshake status viewer.

## Install

```sh
sudo apt install wireguard-tools python3-gi gir1.2-gtk-3.0 iproute2 polkitd pkexec
# (Debian 11 / older: policykit-1 instead of polkitd pkexec)
# recommended (nicer tray icon on XFCE, DNS support, QR export):
sudo apt install gir1.2-ayatanaappindicator3-0.1 openresolv qrencode

./install.sh        # launcher in ~/.local/bin + menu entry
wg-tray             # run it
```

Without the AppIndicator bindings the app falls back to `Gtk.StatusIcon`,
which works fine on XFCE's X11 systray.

Run from source without installing: `python3 -m wgtray` from this directory.

## Where things live

| What | Where |
|---|---|
| Tunnels (canonical `.conf`) | `~/.config/wg-tray/tunnels/` (dir 700, files 600) |
| Settings (mode, bypass, launch flags) | `~/.config/wg-tray/settings.json` |
| Runtime configs used for up/down | `~/.cache/wg-tray/runtime/` |
| Log | `~/.cache/wg-tray/wg-tray.log` |

Tunnel names follow the WireGuard interface rules: 1–15 chars of
`A-Z a-z 0-9 _ = + . -`.

## How it works

- **Privilege model**: the tray polls interface state with `ip link` — *no root,
  no prompts*. `pkexec wg-quick up/down <runtime.conf>` runs only when you toggle
  a tunnel (and `pkexec wg show` for the Status dialog). Dismissing the polkit
  prompt simply cancels the action.
- **Mode switching never edits your `.conf`**. On activation a runtime copy is
  rendered with the chosen mode's `AllowedIPs` plus generated `PostUp`/`PostDown`
  bypass routes, and that copy is used for both up and down.

### Full vs split tunnel

- **Full**: `AllowedIPs = 0.0.0.0/0, ::/0` as written; wg-quick applies its
  standard fwmark/policy-routing treatment.
- **Split**: every `/0` in `AllowedIPs` is replaced by the two halves
  `0.0.0.0/1 + 128.0.0.0/1` (and `::/1 + 8000::/1`). They cover everything but
  are *more specific than the default route*, so:
  - your real default route stays untouched,
  - directly-connected LAN routes (e.g. your `/24`) keep winning → LAN traffic
    never enters the tunnel,
  - existing sessions (RDP, SSH) are not hijacked by wg-quick's fwmark rule.
  More-specific CIDRs already in your config (site-to-site subnets) pass through
  unchanged in both modes.
- **Endpoint bypass (split mode)**: without the fwmark, the tunnel's own UDP
  packets to the endpoint would follow the `/1` routes into the tunnel (loop).
  wg-tray resolves the endpoint at activation time and adds a `/32` host route
  via your original default gateway (`PostUp`), removed on `PostDown`.

- **Bypass routes…** (per tunnel): extra IPs/CIDRs that always use the original
  gateway — e.g. the public IP of the machine you RDP *from*, when activating
  the tunnel on a remote VM. Works in both modes.
- **Use local DNS** (per tunnel): comments out the tunnel's `DNS=` line at
  activation, so the system keeps its current resolvers (e.g. your LAN /
  Pi-hole DNS). Works in both modes; in split mode queries to LAN resolvers
  stay outside the tunnel anyway.

### Kill switch

Per-tunnel option (Manage tunnels → *Kill switch*). Requires `nftables`
(`sudo apt install nftables`). While engaged, an `inet wg_tray_ks` table
with `policy drop` on OUTPUT allows only: loopback, established/related,
the tunnel interface(s), endpoint IPs (v4 **and** v6), your bypass list,
connected LAN subnets, DHCP (v4+v6), ICMPv6 control (NDP/RA/PMTUD — the
classic v6 kill-switch pitfall), ICMPv4 unreachable/time-exceeded, and
system DNS servers that do not route via the tunnel.

Semantics: rules install only after a successful `up` and are removed only
after a successful `down` (combined into the same pkexec call — no extra
prompt). If the tunnel drops unexpectedly the rules **stay**: traffic is
blocked until you reconnect or disable the kill switch. If the app was not
running when a drop left rules behind, startup offers to unblock.

### WARP one-click

Generates an X25519 keypair locally (`wg genkey`), registers the public key with
Cloudflare's WARP API (`api.cloudflareclient.com/v0a737/reg`, same request as the
reference generator), and writes a config with the assigned addresses, peer key,
endpoint (`engage.cloudflareclient.com:2408`), Cloudflare DNS and MTU 1280.
Registering implies the Cloudflare WARP ToS — the dialog asks you to accept it.
Only your **public** key leaves the machine.

## Notes & caveats

- **DNS**: `wg-quick` needs `resolvconf`/`openresolv` (or systemd-resolved) to
  apply `DNS=` lines. MX may not ship it — install `openresolv`, or remove the
  `DNS=` line in the editor. The app warns at startup if support is missing.
- Split-mode endpoint bypass resolves the endpoint hostname **at activation
  time**; if the endpoint IP changes while the tunnel is up, re-toggle it.
- **Boot / slow WiFi**: connect-on-launch waits up to 90 s for a default
  route and retries failed activations 3×; split mode refuses to activate
  without a resolvable (or persistently cached) endpoint IP, so a tunnel
  can never come up looping into itself. Endpoint IPs are cached in
  `~/.cache/wg-tray/endpoint-cache.json` after each successful resolution.
- Exported zips/files contain **private keys** (the app warns and chmods 600).
- If the app restarts while a tunnel is up, deactivation re-renders the runtime
  config from current settings (best effort — keep mode/bypass unchanged between
  up and down for exact PostDown symmetry).
- X11/XFCE is the target (no Wayland-specific handling).

## Development

```sh
python3 -m unittest discover -s tests -v   # unit tests (no display needed)
python3 -m compileall wgtray               # syntax check
python3 -m wgtray                          # run from source
```

### Manual checklist on MX

1. Tray icon appears gray; tooltip says no tunnel active.
2. Add Tunnel… → template with keys appears; public key shown; Save works;
   invalid names/configs are rejected with a message.
3. Click the tunnel → polkit prompt → tunnel up; icon turns green; checkmark set.
4. Add WARP Tunnel… (split) → config created; activate; `ip route` shows the
   two `/1` routes and the endpoint `/32` bypass; LAN and existing RDP/SSH stay alive.
5. Manage tunnels → Routing mode → Full; re-toggle; default route now via wg table.
6. Bypass routes… → add your RDP client IP; re-toggle; `ip route get <ip>` uses
   the original gateway.
7. Status… → one polkit prompt → handshake/transfer output.
8. Export All → zip contains the `.conf`s; Import on another machine round-trips.
9. Autostart on login → `~/.config/autostart/wg-tray.desktop` created; relogin starts the app.
10. Quit removes the icon; tunnels stay up (wg-quick interfaces are kernel-side).