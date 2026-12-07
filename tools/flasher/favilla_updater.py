#!/usr/bin/env python3
"""Favilla KEY Updater - put a new Favilla KEY firmware on a KEY over USB.

A small window program for Windows (and anywhere Python runs). It:
  1. finds the KEY on USB;
  2. fetches the newest signed firmware from the public releases repo, or takes
     a file the owner picks (for people who build it themselves);
  3. checks the image: an ESP32-S3 app, fits the app partition, and, for a
     Favilla release, its sha256 matches the release manifest and its Secure Boot
     signature verifies against the Favilla public key built into this program;
  4. asks the KEY whether Secure Boot and flash encryption are on;
  5. writes the app ONLY, at 0x10000. Never the bootloader, never the partition
     table, never NVS: the KEY's keys, PINs, vault and settings are untouched.

Refusals, whatever the owner clicks:
  - flash encryption on: nothing is written;
  - Secure Boot on and the image does not verify against the Favilla key: nothing
    is written (it would not start);
  - a Favilla release whose sha256 does not match its manifest: nothing is written;
  - a signed release whose signature does not verify, once the Favilla public key
    is built in.

Until the public key is added (tools/flasher/favilla_sb_pub.pem, then rebuild),
releases are checked by their manifest's sha256 only, and only KEYs WITHOUT
Secure Boot can take them (the dev units). Adding the key turns the signature
check on with no other change.

The flashing itself is esptool (Espressif's own tool), run in-process.
"""
import hashlib
import io
import json
import os
import re
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import redirect_stdout, redirect_stderr

APP_NAME = "Favilla KEY Updater"
APP_VERSION = "1.1.0"
RELEASES_REPO = os.environ.get("FAVILLA_RELEASES_REPO", "Favilla-Pty-Ltd/favilla-key-releases")
APP_OFFSET = 0x10000
APP_MAX = 0x640000          # app0 in partitions_favilla_16mb.csv
ESP_VID = 0x303A            # Espressif's USB vendor id (the KEY's loader and its app port)
SECTOR = 4096
CHIP_ID_ESP32S3 = 9
APP_DESC_MAGIC = 0xABCD5432
PUBKEY_NAME = "favilla_sb_pub.pem"


def resource(name):
    """A file shipped next to this script, or inside the one-file build."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


# ---------------------------------------------------------------- image checks
class ImageInfo:
    def __init__(self):
        self.size = 0
        self.sha256 = ""
        self.version = ""
        self.project = ""
        self.date = ""
        self.signed = False      # ends in a Secure Boot v2 signature sector (layout only)
        self.problems = []


def inspect_image(data):
    """What can be told about an app image without any key."""
    info = ImageInfo()
    info.size = len(data)
    info.sha256 = hashlib.sha256(data).hexdigest()
    if len(data) < 64 or data[0] != 0xE9:
        info.problems.append("not an ESP32 app image (no 0xE9 header)")
        return info
    # Extended header: byte 12..13 = chip id (ESP-IDF esp_image_header_t).
    chip = struct.unpack_from("<H", data, 12)[0]
    if chip != CHIP_ID_ESP32S3:
        info.problems.append("built for another chip (chip id %d, the KEY is an ESP32-S3)" % chip)
    if len(data) > APP_MAX:
        info.problems.append("too big for the KEY's app space (%d bytes, at most %d)" % (len(data), APP_MAX))
    # esp_app_desc_t sits at the start of the first segment's data; find its magic.
    i = data.find(struct.pack("<I", APP_DESC_MAGIC), 0, 4096)
    if i >= 0 and i + 112 <= len(data):
        def s(off, n):
            return data[i + off:i + off + n].split(b"\0", 1)[0].decode("ascii", "replace")
        info.version, info.project = s(16, 32), s(48, 32)
        info.date = (s(96, 16) + " " + s(80, 16)).strip()
    # espsecure sign_data (v2): the image padded to whole sectors + one signature sector
    # whose first byte is 0xE7 (the signature block magic).
    info.signed = len(data) >= 2 * SECTOR and len(data) % SECTOR == 0 and data[-SECTOR] == 0xE7
    return info


WRITE_PCT = re.compile(r"Writing at 0x[0-9a-fA-F]+ \[[^\]]*\]\s+([0-9.]+)%")


class _ProgressTee(io.StringIO):
    """Keeps esptool's text, and hands each 'Writing at ... [====>  ] 45.2%' line's
    percentage to on_pct (esptool 5 prints one such line per block it writes).
    The many progress lines are left out of the text, except the last one."""

    def __init__(self, on_pct):
        super().__init__()
        self.on_pct = on_pct
        self.last = ""

    def write(self, s):
        m = WRITE_PCT.search(s)
        if m:
            self.last = s.strip()
            try:
                self.on_pct(float(m.group(1)))
            except Exception:
                pass
            return len(s)
        if self.last and s.strip():
            super().write(self.last + "\n")
            self.last = ""
        return super().write(s)

    def getvalue(self):
        return super().getvalue() + (self.last + "\n" if self.last else "")


def run_esp(module, argv, on_pct=None):
    """Run esptool / espsecure in-process. Returns (exit code, text output).
    on_pct, if given, is called with the write percentage (0 to 100) as it goes."""
    buf = _ProgressTee(on_pct) if on_pct else io.StringIO()
    code = 0
    with redirect_stdout(buf), redirect_stderr(buf):
        try:
            if module == "esptool":
                import esptool
                esptool.main(argv)
            else:
                import espsecure
                espsecure.main(argv)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except Exception as e:  # esptool's FatalError and friends
            buf.write("\nERROR: %s\n" % e)
            code = 2
    return code, re.sub(r"\x1b\[[0-9;]*m", "", buf.getvalue())


def verify_signature(path, pubkey):
    """True when the image's Secure Boot v2 signature verifies against pubkey."""
    code, out = run_esp("espsecure", ["verify_signature", "--version", "2", "--keyfile", pubkey, path])
    return code == 0 and "verification successful" in out, out


def parse_security(text):
    """Secure Boot / flash encryption from `esptool get_security_info`."""
    sb = re.findall(r"Secure Boot:\s*(Enabled|Disabled)", text)
    fe = re.findall(r"Flash Encryption:\s*(Enabled|Disabled)", text)
    return (sb[-1] == "Enabled") if sb else None, (fe[-1] == "Enabled") if fe else None


# ---------------------------------------------------------------- the KEY
def key_ports():
    """Serial ports that belong to an Espressif chip (the KEY), as (device, description)."""
    from serial.tools import list_ports
    out = []
    for p in list_ports.comports():
        if p.vid == ESP_VID:
            out.append((p.device, p.description or ""))
    return out


def on_port(argv_builder, port, log):
    """Run an esptool command; if the KEY reboots into its loader on a new port
    while it runs (a KEY running its normal build does this), run it again there.
    Returns (code, output, port used)."""
    before = {d for d, _ in key_ports()}
    code, out = run_esp("esptool", argv_builder(port))
    if code != 0:
        time.sleep(2.5)
        now = {d for d, _ in key_ports()}
        fresh = sorted(now - before)
        if port not in now and fresh:
            log("The KEY restarted into its loader on %s (it was on %s). Trying again there." % (fresh[0], port))
            port = fresh[0]
            code, out = run_esp("esptool", argv_builder(port))
    return code, out, port


def security_info(port, log):
    code, out, port = on_port(lambda p: ["--chip", "esp32s3", "--port", p, "--after", "no_reset", "get_security_info"], port, log)
    sb, fe = parse_security(out)
    return code, out, port, sb, fe


def write_app(port, path, secure_boot, on_pct=None):
    argv = ["--chip", "esp32s3", "--port", port, "--before", "default_reset", "--after", "hard_reset"]
    if secure_boot:
        argv.append("--no-stub")   # Secure Download Mode runs the ROM loader only
    argv += ["write_flash", "0x%X" % APP_OFFSET, path]
    return run_esp("esptool", argv, on_pct)


# ---------------------------------------------------------------- releases
def tls_contexts():
    """TLS contexts to try, best first. Windows' own certificate check (truststore:
    the OS store, roots fetched on demand, a company or antivirus root), then
    Mozilla's list (certifi), then Python's default. Bench 2 Dec 2026: the bundled
    program's default context failed with CERTIFICATE_VERIFY_FAILED on Windows,
    because Python reads the store once and never fetches a missing root.
    Every context verifies the certificate; none turns checking off."""
    import ssl
    out = []
    try:
        import truststore
        out.append(("Windows certificate store", truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)))
    except Exception:
        pass
    try:
        import certifi
        out.append(("Mozilla certificate list", ssl.create_default_context(cafile=certifi.where())))
    except Exception:
        pass
    out.append(("Python default", ssl.create_default_context()))
    return out


def http_get(url, accept=None):
    req = urllib.request.Request(url, headers={"User-Agent": "%s/%s" % (APP_NAME, APP_VERSION)})
    if accept:
        req.add_header("Accept", accept)
    last = None
    for _name, ctx in tls_contexts():
        try:
            with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
                return r.read()
        except urllib.error.URLError as e:
            import ssl
            if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                last = e
                continue          # this store did not know the issuer: try the next one
            raise
    raise RuntimeError("the secure connection to GitHub could not be checked (%s). "
                       "If this PC is behind a company proxy or antivirus that inspects web traffic, "
                       "try another network." % (getattr(last, "reason", last),))


def latest_release():
    """The newest release of RELEASES_REPO: (tag, manifest dict, image bytes)."""
    try:
        rel = json.loads(http_get("https://api.github.com/repos/%s/releases/latest" % RELEASES_REPO, "application/vnd.github+json"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError("no release has been published in %s yet" % RELEASES_REPO)
        if e.code == 403:
            raise RuntimeError("GitHub refused the request (rate limit?). Wait a few minutes and try again")
        raise
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    if "manifest.json" not in assets:
        raise RuntimeError("the release %s has no manifest.json" % rel.get("tag_name"))
    manifest = json.loads(http_get(assets["manifest.json"]))
    name = manifest.get("image", "firmware-signed.bin")
    if name not in assets:
        raise RuntimeError("the release %s has no %s" % (rel.get("tag_name"), name))
    return rel.get("tag_name", ""), manifest, http_get(assets[name])


def release_signature_problems(info, has_key, verified):
    """Problems with a release's signature (empty = it may go to a KEY without
    Secure Boot; a KEY with Secure Boot also needs verified=True, checked at write).
    With the Favilla key built in, a signed release must verify. Without it, or for
    an unsigned dev release, there is nothing to check here."""
    if info.signed and has_key and not verified:
        return ["its Favilla signature does not verify"]
    return []


def check_manifest(manifest, data):
    """Problems with a release image against its manifest (empty list = fine)."""
    p = []
    want = str(manifest.get("sha256", "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        p.append("the manifest has no valid sha256")
    elif hashlib.sha256(data).hexdigest() != want:
        p.append("the download does not match the manifest's sha256")
    if "size" in manifest and int(manifest["size"]) != len(data):
        p.append("the download is not the size the manifest says")
    return p


# ---------------------------------------------------------------- the window
def main():
    """The window (updater_window.py, in the Favilla style)."""
    import updater_window
    demo = sys.argv[sys.argv.index("--demo") + 1] if "--demo" in sys.argv[:-1] else None
    updater_window.main(demo)


def selftest():
    """`FavillaKeyUpdater --selftest`: the bundled esptool and espsecure work (used by CI)."""
    c1, o1 = run_esp("esptool", ["version"])
    c2, o2 = run_esp("espsecure", ["--help"])
    has_key = os.path.isfile(resource(PUBKEY_NAME))
    look = all(os.path.isfile(resource(os.path.join("assets", f))) for f in
               ("Archivo-400.ttf", "Archivo-700.ttf", "JetBrainsMono-400.ttf", "ember.ico"))
    line = "esptool: %s | espsecure: %s | fonts and icon: %s | Favilla public key built in: %s" % (
        "ok" if c1 == 0 else "FAILED", "ok" if c2 == 0 and "verify" in o2 else "FAILED",
        "ok" if look else "MISSING", "yes" if has_key else "no")
    if sys.stdout:
        print(line)
    with open("updater-selftest.txt", "w") as f:   # the windowed .exe has no console
        f.write(line + "\n")
    return 0 if c1 == 0 and c2 == 0 and look else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    main()
