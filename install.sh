#!/bin/sh
# wg-tray installer for MX Linux / Debian XFCE (and similar).
# Installs a launcher in ~/.local/bin and a menu entry; no system files touched.
set -eu

REPO="$(cd "$(dirname "$0")" && pwd)"

echo "==> Checking dependencies"
MISSING=""
command -v wg >/dev/null 2>&1 || MISSING="$MISSING wireguard-tools"
command -v wg-quick >/dev/null 2>&1 || MISSING="$MISSING wireguard-tools"
if ! command -v pkexec >/dev/null 2>&1; then
    # Debian 12+ split policykit-1 into polkitd + pkexec
    if apt-cache show polkitd >/dev/null 2>&1 && apt-cache show pkexec >/dev/null 2>&1; then
        MISSING="$MISSING polkitd pkexec"
    else
        MISSING="$MISSING policykit-1"
    fi
fi
command -v ip >/dev/null 2>&1 || MISSING="$MISSING iproute2"
python3 -c "import gi; gi.require_version('Gtk','3.0'); from gi.repository import Gtk" 2>/dev/null \
    || MISSING="$MISSING python3-gi gir1.2-gtk-3.0"

if [ -n "$MISSING" ]; then
    MISSING=$(printf '%s\n' $MISSING | sort -u | tr '\n' ' ')
    echo "Missing packages:$MISSING"
    echo "Install them with:"
    echo "  sudo apt install $MISSING"
    exit 1
fi

if ! python3 -c "import gi; gi.require_version('AyatanaAppIndicator3','0.1')" 2>/dev/null \
   && ! python3 -c "import gi; gi.require_version('AppIndicator3','0.1')" 2>/dev/null; then
    echo "NOTE: AppIndicator bindings not found; the Gtk.StatusIcon fallback will be used."
    echo "For the nicer indicator on XFCE: sudo apt install gir1.2-ayatanaappindicator3-0.1"
fi

if ! command -v resolvconf >/dev/null 2>&1 && ! command -v resolvectl >/dev/null 2>&1; then
    echo "NOTE: for tunnels with a DNS= line, wg-quick needs openresolv:"
    echo "  sudo apt install openresolv"
fi

echo "==> Installing launcher to ~/.local/bin/wg-tray"
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/wg-tray" <<EOF
#!/bin/sh
cd "$REPO" && exec python3 -m wgtray "\$@"
EOF
chmod +x "$HOME/.local/bin/wg-tray"

echo "==> Installing menu entry"
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/wg-tray.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=wg-tray
Comment=WireGuard tray manager
Exec=$HOME/.local/bin/wg-tray
Icon=$REPO/assets/wg-tray-active.svg
Terminal=false
Categories=Network;
StartupNotify=false
EOF
command -v update-desktop-database >/dev/null 2>&1 \
    && update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true

echo ""
echo "Done. Start it with:  wg-tray   (or find 'wg-tray' in the menu)"
echo "Enable 'Autostart on login' from the tray menu to launch it with XFCE."
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "NOTE: ~/.local/bin is not in your PATH; log out/in or add it." ;;
esac