#!/usr/bin/env bash
# Handshake Lab — Kali Linux kurulum ve kısayol oluşturma betiği.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SKIP_DEPS=0
WITH_WORDLISTS=0
NO_DESKTOP=0

usage() {
  cat <<'EOF'
Kullanım: ./install-kali.sh [seçenekler]

  --skip-deps        apt ile araç kurulumunu atla (zaten kuruluysa)
  --with-wordlists   wordlists paketini de kur (rockyou.txt.gz dahil)
  --no-desktop       masaüstü ve uygulama menüsü kısayolu oluşturma
  --help             bu yardımı göster

Bu betik aircrack-ng, hashcat ve hcxtools paketlerini kurar; ardından
~/.local/bin/handshake-lab başlatıcısını ve bir masaüstü kısayolu oluşturur.
EOF
}

for arg in "$@"; do
  case "$arg" in
    --skip-deps) SKIP_DEPS=1 ;;
    --with-wordlists) WITH_WORDLISTS=1 ;;
    --no-desktop) NO_DESKTOP=1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Bilinmeyen seçenek: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

SUDO=()
if [ "$SKIP_DEPS" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  if ! command -v sudo >/dev/null 2>&1; then
    echo "Hata: sudo bulunamadı. Betiği root olarak çalıştır ya da --skip-deps kullan." >&2
    exit 1
  fi
  SUDO=(sudo)
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Hata: python3 bulunamadı. Kali'de: sudo apt install -y python3" >&2
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 9):
    raise SystemExit("Hata: Python 3.9 veya üzeri gerekli. Kurulu sürüm: " + sys.version.split()[0])
PY

if [ "$SKIP_DEPS" -eq 0 ]; then
  echo "» Kali paket listesi güncelleniyor…"
  "${SUDO[@]}" apt-get update
  echo "» aircrack-ng, hashcat ve hcxtools kuruluyor…"
  "${SUDO[@]}" apt-get install -y aircrack-ng hashcat hcxtools
  if [ "$WITH_WORDLISTS" -eq 1 ]; then
    echo "» wordlists paketi kuruluyor…"
    "${SUDO[@]}" apt-get install -y wordlists
  fi
fi

echo "» Uygulama dosyaları denetleniyor…"
chmod +x "$ROOT/app.py" 2>/dev/null || true
python3 -m compileall -q "$ROOT/handshake_lab" "$ROOT/app.py"

echo "» Başlatıcı ve kısayollar hazırlanıyor…"
python3 - "$ROOT" "$NO_DESKTOP" <<'PY'
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
no_desktop = sys.argv[2] == "1"
home = Path.home()
bindir = home / ".local" / "bin"
bindir.mkdir(parents=True, exist_ok=True)
wrapper = bindir / "handshake-lab"
wrapper_text = (
    "#!/usr/bin/env bash\n"
    "set -euo pipefail\n"
    f"exec python3 {shlex.quote(str(root / 'app.py'))} \"$@\"\n"
)
wrapper.write_text(wrapper_text, encoding="utf-8")
wrapper.chmod(0o755)

def desktop_quote(value: str) -> str:
    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$")
    return f'"{value}"'

desktop_text = "\n".join(
    [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.0",
        "Name=Handshake Lab",
        "Comment=Yerel WPA/WPA2 el sıkışma kelime listesi testi",
        f"Exec={desktop_quote(str(wrapper))} serve",
        "Icon=network-wireless",
        "Terminal=true",
        "Categories=Network;Security;",
        "StartupNotify=true",
        "Path=" + str(root),
        "",
    ]
)

if not no_desktop:
    applications = home / ".local" / "share" / "applications"
    applications.mkdir(parents=True, exist_ok=True)
    menu_entry = applications / "handshake-lab.desktop"
    menu_entry.write_text(desktop_text, encoding="utf-8")
    menu_entry.chmod(0o755)
    desktop_dir = home / "Desktop"
    try:
        if shutil.which("xdg-user-dir"):
            result = subprocess.run(
                ["xdg-user-dir", "DESKTOP"], capture_output=True, text=True, timeout=3, check=False
            )
            candidate = Path(result.stdout.strip()) if result.returncode == 0 else None
            if candidate and candidate.is_dir():
                desktop_dir = candidate
    except (OSError, subprocess.SubprocessError):
        pass
    if desktop_dir.is_dir():
        shortcut = desktop_dir / "handshake-lab.desktop"
        shortcut.write_text(desktop_text, encoding="utf-8")
        shortcut.chmod(0o755)
        if shutil.which("gio"):
            try:
                subprocess.run(
                    ["gio", "set", str(shortcut), "metadata::trusted", "true"],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
    if shutil.which("update-desktop-database"):
        try:
            subprocess.run(
                ["update-desktop-database", str(applications)],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
PY

if [ ! -f /usr/share/wordlists/rockyou.txt ] && [ ! -f /usr/share/wordlists/rockyou.txt.gz ]; then
  echo
  echo "Not: Sistemde rockyou kelime listesi bulunamadı."
  echo "     İstersen şu komutla kurabilirsin: sudo apt install -y wordlists"
  echo "     Ya da uygulamanın Listeler sekmesinden kendi listeni yükle."
fi

echo
echo "Kurulum tamamlandı."
echo "Başlatmak için: ~/.local/bin/handshake-lab"
echo " (komut bulunamazsa: export PATH=\"\$HOME/.local/bin:\$PATH\")"
echo "Arayüz: http://127.0.0.1:8765"
echo "Masaüstü kısayolu: Handshake Lab (Terminal ile açılır)"
echo
python3 "$ROOT/app.py" doctor || true
