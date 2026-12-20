#!/usr/bin/env python3
import sys, os, time, threading, subprocess, ctypes, socket, winreg, logging
import json
import copy
import shutil
import http.client
import urllib.request
import tkinter as tk
from tkinter import font
from collections import deque
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from logging.handlers import RotatingFileHandler

# ═══════════════════════════════════════════════════════════════
#  DPI AWARENESS
# ═══════════════════════════════════════════════════════════════
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

# ═══════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════
def _app_dir() -> str:
    """The folder the program lives in — where its log and settings belong.

    From source that is the folder holding the .pyw.  A packaged build is
    different: a one-file .exe (PyInstaller or Nuitka) unpacks itself to a
    temporary folder that is deleted on exit, and __file__ points there.  A log
    or sparenet_settings.json written beside __file__ would vanish every time the
    program closed — taking the remembered adapters, the strip's position and
    the crash-survival record of which adapters had IPv6 switched off with it.
    So a packaged build anchors to the real .exe instead.
    """
    compiled = globals().get("__compiled__")          # Nuitka
    containing = getattr(compiled, "containing_dir", None)
    if containing:
        return containing
    if getattr(sys, "frozen", False):                  # PyInstaller
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


_LOG_PATH = os.path.join(_app_dir(), "sparenet.log")

# The version this file is, and where its releases are published.  The update
# check (off unless the user turns it on) compares the two.
APP_VERSION = "1.0.0"
GITHUB_REPO = "ahmedassem-dev/sparenet"
# Log files are kept large and logging errors are made non-fatal on purpose.
# On Windows, a rotation that happens while another thread is mid-write raises
# PermissionError out of log.warning() itself, which will kill the calling
# worker thread outright.  Frequent rotation plus chatty threads is therefore a
# reliability problem, not just a disk one.
logging.raiseExceptions = False
_handler  = RotatingFileHandler(_LOG_PATH, maxBytes=4_000_000, backupCount=2,
                                encoding="utf-8", delay=True)
_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%m-%d %H:%M:%S"))
log = logging.getLogger("HUD")
# Debug logging is verbose enough to matter on a machine that is also holding a
# video call.  Pass --debug on the command line when diagnosing something.
log.setLevel(logging.DEBUG if "--debug" in sys.argv else logging.INFO)
log.addHandler(_handler)

# ═══════════════════════════════════════════════════════════════
#  POWERSHELL HELPER
#
#  Defined up here rather than down in the routing engine because module-level
#  startup work — waking the tether helper, checking the Geolocation Service —
#  now needs it before that section has been reached.
# ═══════════════════════════════════════════════════════════════
_CREATE_NO_WINDOW = 0x08000000

# Every PowerShell this program starts writes its output as UTF-8.  Left at
# the console default it writes the OEM code page, which turns every character
# outside it into a literal '?' before Python ever sees it — so an Arabic or
# Japanese SSID came back as "???", and an adapter whose Windows name is not
# ASCII (イーサネット on a Japanese install) could never be found again by name.
_PS_UTF8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "


def _ps_argv(cmd: str) -> list[str]:
    """The command line for one PowerShell call.

    -NoProfile always.  Without it every call also runs the user's profile
    script — slow, able to print noise into output we parse, and, since this
    process is elevated, a way for anything that can edit that per-user file
    to have its code run with administrator rights.

    And never -ExecutionPolicy Bypass.  Execution policy governs script FILES;
    everything here is passed inline with -Command, and every cmdlet used was
    verified to work identically under the strictest policies (Restricted and
    AllSigned).  The flag bought nothing, and "elevated PowerShell with
    -ExecutionPolicy Bypass" is one of the first things antivirus heuristics
    look for.
    """
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_UTF8 + cmd]


def _ps(cmd: str, timeout: int = 8) -> bool:
    try:
        r = subprocess.run(_ps_argv(cmd), capture_output=True,
                           creationflags=_CREATE_NO_WINDOW, timeout=timeout)
        return r.returncode == 0
    except Exception as ex:
        log.debug("PowerShell call failed: %s", ex)
        return False


def _run_quiet(argv: list[str], timeout: float) -> bool:
    """Run a console tool directly — no shell, no PowerShell in between.

    Arguments are handed to the program as a list, so nothing inside them (a
    network name with a quote or a $ in it, say) is ever parsed as syntax.
    """
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout,
                           creationflags=_CREATE_NO_WINDOW)
        return r.returncode == 0
    except Exception as ex:
        log.debug("%s failed: %s", argv[0], ex)
        return False


def _renew_dhcp(iface_name: str, timeout: float = 15) -> bool:
    """Ask for a fresh DHCP lease on one adapter."""
    if not iface_name:
        return False
    return _run_quiet(["ipconfig", "/renew", iface_name], timeout)


# ═══════════════════════════════════════════════════════════════
#  LOCATION SERVICES – robust auto‑enable + auto‑revert
# ═══════════════════════════════════════════════════════════════
# The four places Windows consults for "is location on".  Writing only the
# first (per-user consent) has no effect: the machine-wide switch overrules it.
_LOCATION_HKCU   = (r"Software\Microsoft\Windows\CurrentVersion"
                    r"\CapabilityAccessManager\ConsentStore\location")
_LOCATION_HKLM   = (r"SOFTWARE\Microsoft\Windows\CurrentVersion"
                    r"\CapabilityAccessManager\ConsentStore\location")
_SENSOR_OVERRIDE = (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor"
                    r"\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}")
_LFSVC_CONFIG    = r"SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration"
_LOCATION_POLICY = r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"

# Per-app consent for a desktop (non-packaged) program.  The subkey name is the
# full path to the executable with every backslash replaced by '#'.  The global
# switch alone is not enough on 24H2: the machine can be "on" while this
# specific binary is still denied, which reads as a silent, total failure.
_LOCATION_NONPACKAGED = _LOCATION_HKCU + r"\NonPackaged"

# (hive, path, name) -> (previous_value, type).  Exactly what we changed.
_location_prev: dict = {}


def _psq(s: str) -> str:
    """Escape a value for use inside a PowerShell single-quoted string.

    Adapter names go straight into PowerShell and netsh command lines, and a
    single-quoted PowerShell string ends at the first unescaped apostrophe.
    An adapter called "Sam's Dongle" therefore does not produce a command
    with a quoted name in it — it produces a command that ends early and then
    tries to execute the remainder.  In practice that silently breaks the exit
    cleanup, which is the code that switches the user's adapters back on.

    PowerShell escapes a literal apostrophe by doubling it.  Applied at every
    interpolation site rather than at the source, because the names arrive from
    several places (config file, live enumeration, re-discovery) and guarding
    the boundary is the only version of this that stays true.

    PowerShell also treats the typographic quotes ‘ ’ ‚ ‛ as apostrophes, so
    "Sam’s Dongle" — the form a phone keyboard or Word produces — ends the
    string just as surely as a plain apostrophe does.  Each of those is doubled
    too; a doubled one is read as a single literal quote.

    There is deliberately no double-quoted equivalent.  Inside "..." PowerShell
    expands $(...), so a network name containing one would be executed.  Values
    that must reach a console tool are passed as a plain argument list instead
    (see _run_quiet), never spliced into a double-quoted command.
    """
    out = str(s)
    for q in ("'", "‘", "’", "‚", "‛"):
        out = out.replace(q, q + q)
    return out


def _read_reg(hive, path: str, name: str):
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except (FileNotFoundError, OSError):
        return None


def _write_reg(hive, path: str, name: str, value, rtype) -> bool:
    try:
        with winreg.CreateKeyEx(hive, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, rtype, value)
        return True
    except Exception as ex:
        log.warning("Registry write failed (%s\\%s): %s", path, name, ex)
        return False


def _delete_reg(hive, path: str, name: str) -> bool:
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
        return True
    except (FileNotFoundError, OSError):
        return True
    except Exception as ex:
        log.warning("Registry delete failed (%s\\%s): %s", path, name, ex)
        return False


def is_location_enabled() -> bool:
    """Location counts as ON only when the master switch and the per-user
    consent both agree.  Checking per-user consent alone reports false positives."""
    if _read_reg(winreg.HKEY_CURRENT_USER, _LOCATION_HKCU, "Value") != "Allow":
        return False
    master = _read_reg(winreg.HKEY_LOCAL_MACHINE, _SENSOR_OVERRIDE,
                       "SensorPermissionState")
    if master is not None and master != 1:
        return False
    return True

def _lfsvc_state() -> tuple[str, str]:
    """(StartType, Status) of the Geolocation Service, e.g. ('Disabled','Stopped')."""
    rows = _ps_json(
        "$s = Get-Service lfsvc -ErrorAction SilentlyContinue; "
        "if ($s) { [pscustomobject]@{start=$s.StartType.ToString();"
        "status=$s.Status.ToString()} | ConvertTo-Json -Compress }",
        timeout=10,
    )
    if rows:
        return rows[0].get("start", ""), rows[0].get("status", "")
    return "", ""


def _ensure_lfsvc_running() -> str | None:
    """Make sure the Geolocation Service can actually run.

    Returns the previous StartType if we changed it, so exit can put it back.
    A Disabled service is the usual reason the registry writes appear to do
    nothing at all.
    """
    start, status = _lfsvc_state()
    if not start:
        log.warning("Geolocation Service (lfsvc) not found on this machine")
        return None
    previous = None
    if start.lower() == "disabled":
        log.info("Geolocation Service is Disabled – setting it to Manual so "
                 "location can be switched on")
        if _ps("Set-Service lfsvc -StartupType Manual -ErrorAction SilentlyContinue",
               timeout=15):
            previous = start
    if status.lower() != "running":
        _ps("Start-Service lfsvc -ErrorAction SilentlyContinue", timeout=20)
    return previous


def _location_policy_blocked() -> bool:
    """True if a Group Policy forbids location.  We report that; we do not
    override it — a policy is somebody's deliberate decision."""
    val = _read_reg(winreg.HKEY_LOCAL_MACHINE, _LOCATION_POLICY, "DisableLocation")
    return val == 1


def _this_exe_consent_key() -> str:
    """The NonPackaged consent subkey name for the binary we are running as.

    Windows keys per-app desktop consent on the full image path with every
    backslash replaced by '#'.  For a frozen build that is the .exe; running
    from source it is pythonw.exe, which is the process Windows actually sees
    asking for the Wi-Fi APIs.
    """
    try:
        exe = os.path.abspath(sys.executable)
        return exe.replace("\\", "#")
    except Exception:
        return ""


def _grant_this_app_location() -> bool:
    """Allow *this* executable to use location, independently of the master
    switch.  Cheap, per-user, and reverted on exit."""
    leaf = _this_exe_consent_key()
    if not leaf:
        return False
    path   = _LOCATION_NONPACKAGED + "\\" + leaf
    before = _read_reg(winreg.HKEY_CURRENT_USER, path, "Value")
    if before == "Allow":
        return True
    if _write_reg(winreg.HKEY_CURRENT_USER, path, "Value", "Allow", winreg.REG_SZ):
        _location_prev[(winreg.HKEY_CURRENT_USER, path, "Value")] = (before, winreg.REG_SZ)
        log.info("Location: granted this app (%s) — was %r",
                 os.path.basename(sys.executable), before)
        return True
    return False


def _set_cam_system_global(enable: bool) -> bool:
    """Flip the master location switch the way Windows Settings itself does.

    SystemSettingsAdminFlows is the elevated broker Settings shells out to when
    a privacy toggle needs admin rights.  It is the reason the old approach
    stopped working: since 24H2 the Settings UI is decoupled from raw registry
    injection, so writing ConsentStore by hand is accepted, cached, and then
    ignored — which is exactly the "still reads Deny after writing 2 value(s)"
    line in the log.  Going through the broker updates the CapabilityAccessManager
    consent database as well as the registry, so the change actually sticks.
    """
    try:
        r = subprocess.run(
            ["SystemSettingsAdminFlows", "SetCamSystemGlobal",
             "location", "1" if enable else "0"],
            capture_output=True, timeout=20, creationflags=0x08000000,
        )
        ok = r.returncode == 0
        log.info("Location: SystemSettingsAdminFlows SetCamSystemGlobal location %d -> %s",
                 1 if enable else 0, "ok" if ok else f"rc={r.returncode}")
        return ok
    except FileNotFoundError:
        log.debug("SystemSettingsAdminFlows not present on this build")
    except Exception as ex:
        log.debug("SystemSettingsAdminFlows failed: %s", ex)
    return False


# Location is no longer required for the SSID (see _ssid_from_winrt), so this
# is a fallback rather than a startup step.  It runs at most once per session,
# and only if every location-free route to the SSID has already come up empty.
_location_attempted = False
_location_attempt_lock = threading.Lock()


def ensure_location_on_startup(reason: str = "startup") -> None:
    """Switch Windows location on without any user interaction.

    Order matters.  The per-app grant is tried first because it is the cheapest
    and the most likely thing to be missing; then the master switch through the
    Settings broker; then the raw registry values as a last resort for older
    builds where the broker does not exist.  Every value touched is recorded
    before the change and put back exactly as it was on exit.
    """
    global _location_attempted
    with _location_attempt_lock:
        if _location_attempted:
            return
        _location_attempted = True

    if _location_policy_blocked():
        log.warning("Location is disabled by Group Policy (DisableLocation=1). "
                    "Not overriding a policy setting — enable it in policy if you "
                    "want the HUD to manage it.")
        return

    # Even when the machine-wide switch is on, this particular binary can still
    # be denied, so the per-app grant is worth doing either way.
    _grant_this_app_location()

    if is_location_enabled():
        log.info("Location already ON – per-app consent confirmed, nothing else to do")
        return

    log.info("Location is OFF – enabling it (%s, no user interaction needed)", reason)

    # The service has to be able to start before any of the values mean anything.
    prev_start = _ensure_lfsvc_running()
    if prev_start:
        _location_prev[("SERVICE", "lfsvc", "StartType")] = (prev_start, None)

    # Step 1: the supported route.  If this works the registry writes below are
    # skipped entirely, which is a good thing — they are the invasive part.
    if _set_cam_system_global(True):
        _location_prev[("CAMFLOW", "location", "SetCamSystemGlobal")] = ("0", None)
        for attempt in range(8):
            time.sleep(0.4)
            if is_location_enabled():
                log.info("Location enabled via SystemSettingsAdminFlows (%.1fs)",
                         (attempt + 1) * 0.4)
                return

    # Step 2: direct values, for builds without the broker.
    targets = [
        (winreg.HKEY_CURRENT_USER,  _LOCATION_HKCU,   "Value",                 "Allow", winreg.REG_SZ),
        (winreg.HKEY_LOCAL_MACHINE, _LOCATION_HKLM,   "Value",                 "Allow", winreg.REG_SZ),
        (winreg.HKEY_LOCAL_MACHINE, _SENSOR_OVERRIDE, "SensorPermissionState", 1,       winreg.REG_DWORD),
        (winreg.HKEY_LOCAL_MACHINE, _LFSVC_CONFIG,    "Status",                1,       winreg.REG_DWORD),
    ]
    for hive, path, name, want, rtype in targets:
        before = _read_reg(hive, path, name)
        if before == want:
            continue
        if _write_reg(hive, path, name, want, rtype):
            _location_prev[(hive, path, name)] = (before, rtype)
            log.info("Location: %s\\%s = %r (was %r)", path.rsplit("\\", 1)[-1],
                     name, want, before)

    if _location_prev:
        # lfsvc caches its configuration; without a restart the change is not
        # visible to anything that asks until the next reboot.
        _ps("Restart-Service lfsvc -Force -ErrorAction SilentlyContinue", timeout=25)

    # Give it a few tries — the service takes a moment to come back up and
    # re-read, and declaring failure early is what used to send you to Settings.
    for attempt in range(6):
        time.sleep(0.5)
        if is_location_enabled():
            log.info("Location enabled automatically (%d value(s) changed, "
                     "%.1fs)", len(_location_prev), (attempt + 1) * 0.5)
            return

    start, status = _lfsvc_state()
    log.warning("Location still reads Deny after writing %d value(s) "
                "(lfsvc StartType=%s Status=%s).  The SSID does not depend on "
                "this — GetConnectedSsid is used instead — so the HUD carries "
                "on rather than interrupting you.",
                len(_location_prev), start or "?", status or "?")


def restore_location_on_exit() -> None:
    """Put every location value back exactly as we found it."""
    global _location_prev
    if not _location_prev:
        return
    log.info("Restoring %d location value(s) to their previous state",
             len(_location_prev))
    restart_needed = False
    for (hive, path, name), (before, rtype) in list(_location_prev.items()):
        if hive == "SERVICE":
            # Put the Geolocation Service's start-up type back as we found it.
            st = _safe_start_type(before)
            if st:
                _ps(f"Set-Service lfsvc -StartupType {st} -ErrorAction SilentlyContinue",
                    timeout=15)
                log.info("Location: Geolocation Service start-up type restored to %s", st)
            continue
        if hive == "CAMFLOW":
            # Turn the master switch back off through the same broker that
            # turned it on, so the Settings UI and the consent database agree.
            _set_cam_system_global(False)
            continue
        restart_needed = True
        if before is None:
            _delete_reg(hive, path, name)
            log.info("Location: removed %s\\%s (did not exist before)",
                     path.rsplit("\\", 1)[-1], name)
        else:
            _write_reg(hive, path, name, before, rtype)
            log.info("Location: %s\\%s restored to %r",
                     path.rsplit("\\", 1)[-1], name, before)
    _location_prev = {}
    if restart_needed:
        _ps("Restart-Service lfsvc -Force -ErrorAction SilentlyContinue", timeout=25)
    log.info("Location returned to how it was before the HUD started")


def _safe_start_type(value) -> str:
    """A service start-up type we are willing to put on a command line."""
    v = str(value or "").strip()
    return v if v in ("Automatic", "Manual", "Disabled") else ""


def _location_restore_ps() -> str:
    """restore_location_on_exit, spelled as PowerShell for the deadman.

    The deadman only runs when this process could not clean up after itself,
    so it has to carry its own copy of everything that would otherwise have
    been undone here — location included.  Empty when nothing was changed.
    """
    hive_root = {winreg.HKEY_CURRENT_USER: "HKCU:",
                 winreg.HKEY_LOCAL_MACHINE: "HKLM:"}
    parts: list[str] = []
    restart = False
    for (hive, path, name), (before, rtype) in list(_location_prev.items()):
        if hive == "SERVICE":
            st = _safe_start_type(before)
            if st:
                parts.append(f"Set-Service lfsvc -StartupType {st} -EA SilentlyContinue")
            continue
        if hive == "CAMFLOW":
            parts.append("& SystemSettingsAdminFlows.exe SetCamSystemGlobal location 0 2>$null")
            continue
        root_ = hive_root.get(hive)
        if not root_:
            continue
        restart = True
        lp = "'" + _psq(root_ + "\\" + path) + "'"
        nm = "'" + _psq(name) + "'"
        if before is None:
            parts.append(f"Remove-ItemProperty -LiteralPath {lp} -Name {nm} -EA SilentlyContinue")
        elif rtype == winreg.REG_DWORD and isinstance(before, int):
            parts.append(f"Set-ItemProperty -LiteralPath {lp} -Name {nm} "
                         f"-Value {int(before)} -Type DWord -EA SilentlyContinue")
        else:
            parts.append(f"Set-ItemProperty -LiteralPath {lp} -Name {nm} "
                         f"-Value '{_psq(before)}' -Type String -EA SilentlyContinue")
    if restart:
        parts.append("Restart-Service lfsvc -Force -EA SilentlyContinue")
    return "; ".join(parts)


# ═══════════════════════════════════════════════════════════════
#  WIN32 BINDINGS – IP Helper (unchanged)
# ═══════════════════════════════════════════════════════════════
try:
    iphlpapi = ctypes.windll.iphlpapi
    user32   = ctypes.windll.user32
    shell32  = ctypes.windll.shell32
    AF_INET  = 2
    GAA_FLAG_INCLUDE_PREFIX         = 0x0010
    GAA_FLAG_INCLUDE_GATEWAYS       = 0x0080
    AF_INET6 = 23
    GAA_FLAG_INCLUDE_ALL_INTERFACES = 0x0100
    NO_ERROR                        = 0
    ERROR_BUFFER_OVERFLOW           = 111
    ERROR_INSUFFICIENT_BUFFER       = 122
except Exception as e:
    log.critical("Win32 init failed: %s", e)
    sys.exit(1)

# ═══════════════════════════════════════════════════════════════
#  ELEVATION
#
#  This runs before any other module-level work.  Checking for admin rights
#  further down would mean the whole module body — adapter discovery, the
#  PowerShell inventory, config reads — executes twice: once in the unelevated
#  launcher and again in the elevated child.  That matters because the config
#  records which adapters must be switched back on, and an unelevated pass would
#  read that record, fail to act on it, and clear it.
# ═══════════════════════════════════════════════════════════════
try:
    _IS_ADMIN = bool(shell32.IsUserAnAdmin())
except Exception:
    _IS_ADMIN = False

# True when running as a packaged .exe rather than as a .pyw under an installed
# Python.  Both freezers are checked because they advertise it differently:
# PyInstaller sets sys.frozen, Nuitka defines __compiled__ on the module.
_IS_FROZEN = bool(getattr(sys, "frozen", False)) or "__compiled__" in globals()


def _relaunch_elevated() -> None:
    """Ask Windows for administrator rights, for this copy to then exit.

    The command line is NOT the same for a source run and a frozen build, and
    getting it wrong is precisely why a tool that works from source can fail
    the moment it is packaged:

      * From source, sys.executable is python.exe and sys.argv[0] is the
        script, so the script path must be passed as the first parameter.
      * Frozen, sys.executable and sys.argv[0] are BOTH the .exe.  Passing
        argv[0] would hand the program its own path as a bogus first argument.

    Everything after the program name is forwarded either way, so --debug
    survives the UAC prompt.  Without that, "reproduce it with debug logging"
    is impossible on exactly the machine that is misbehaving.
    """
    tail = sys.argv[1:]
    if _IS_FROZEN:
        params = subprocess.list2cmdline(tail)
    else:
        params = subprocess.list2cmdline([os.path.abspath(sys.argv[0])] + tail)
    try:
        rc = shell32.ShellExecuteW(None, "runas", sys.executable,
                                   params or None, None, 1)
        # ShellExecute reports success as a value above 32.  Anything else —
        # most often the UAC prompt being declined — used to vanish without a
        # trace, which from the outside looks like the program never starting.
        if int(rc or 0) <= 32:
            log.warning("Administrator rights were not granted (ShellExecute "
                        "code %s) – SpareNet cannot run without them", rc)
    except Exception as _elev_ex:
        log.critical("Elevation failed: %s", _elev_ex)


if __name__ == "__main__" and not _IS_ADMIN:
    _relaunch_elevated()
    sys.exit(0)

class SOCKADDR_IN(ctypes.Structure):
    _fields_ = [("sin_family", ctypes.c_short), ("sin_port", ctypes.c_ushort),
                ("sin_addr",   ctypes.c_ubyte * 4), ("sin_zero", ctypes.c_char * 8)]

class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]

class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass
IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length",  ctypes.c_ulong), ("Flags", ctypes.c_ulong),
    ("Next",    ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
]

class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass
IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length",                ctypes.c_ulong),
    ("IfIndex",               ctypes.c_ulong),
    ("Next",                  ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName",           ctypes.c_char_p),
    ("FirstUnicastAddress",   ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress",   ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix",             ctypes.c_wchar_p),
    ("Description",           ctypes.c_wchar_p),
    ("FriendlyName",          ctypes.c_wchar_p),
    ("PhysicalAddress",       ctypes.c_byte * 8),
    ("PhysicalAddressLength", ctypes.c_ulong),
    ("Flags",                 ctypes.c_ulong),
    ("Mtu",                   ctypes.c_ulong),
    ("IfType",                ctypes.c_ulong),
    ("OperStatus",            ctypes.c_int),
    ("Ipv6IfIndex",           ctypes.c_ulong),
    ("ZoneIndices",           ctypes.c_ulong * 16),
    ("FirstPrefix",           ctypes.c_void_p),
    ("TransmitLinkSpeed",     ctypes.c_ulonglong),
    ("ReceiveLinkSpeed",      ctypes.c_ulonglong),
    ("FirstWinsServerAddress",ctypes.c_void_p),
    ("FirstGatewayAddress",   ctypes.c_void_p),
    ("Ipv4Metric",            ctypes.c_ulong),
    ("Ipv6Metric",            ctypes.c_ulong),
    ("Luid",                  ctypes.c_ulonglong),
]

class MIB_IF_ROW2(ctypes.Structure):
    _pack_ = 8
    _fields_ = [
        ("InterfaceLuid",               ctypes.c_ulonglong),
        ("InterfaceIndex",              ctypes.c_ulong),
        ("InterfaceGuid",               ctypes.c_byte * 16),
        ("Alias",                       ctypes.c_wchar * 257),
        ("Description",                 ctypes.c_wchar * 257),
        ("PhysicalAddressLength",       ctypes.c_ulong),
        ("PhysicalAddress",             ctypes.c_byte * 32),
        ("PermanentPhysicalAddress",    ctypes.c_byte * 32),
        ("Mtu",                         ctypes.c_ulong),
        ("Type",                        ctypes.c_ulong),
        ("TunnelType",                  ctypes.c_ulong),
        ("MediaType",                   ctypes.c_ulong),
        ("PhysicalMediumType",          ctypes.c_ulong),
        ("AccessType",                  ctypes.c_ulong),
        ("DirectionType",               ctypes.c_ulong),
        ("InterfaceAndOperStatusFlags", ctypes.c_ulong),
        ("OperStatus",                  ctypes.c_int),
        ("AdminStatus",                 ctypes.c_int),
        ("MediaConnectState",           ctypes.c_int),
        ("NetworkGuid",                 ctypes.c_byte * 16),
        ("ConnectionType",              ctypes.c_int),
        ("TransmitLinkSpeed",           ctypes.c_ulonglong),
        ("ReceiveLinkSpeed",            ctypes.c_ulonglong),
        ("InOctets",                    ctypes.c_ulonglong),
        ("InUcastPkts",                 ctypes.c_ulonglong),
        ("InNUcastPkts",                ctypes.c_ulonglong),
        ("InDiscards",                  ctypes.c_ulonglong),
        ("InErrors",                    ctypes.c_ulonglong),
        ("InUnknownProtos",             ctypes.c_ulonglong),
        ("InUcastOctets",               ctypes.c_ulonglong),
        ("InMulticastOctets",           ctypes.c_ulonglong),
        ("InBroadcastOctets",           ctypes.c_ulonglong),
        ("OutOctets",                   ctypes.c_ulonglong),
        ("OutUcastPkts",                ctypes.c_ulonglong),
        ("OutNUcastPkts",               ctypes.c_ulonglong),
        ("OutDiscards",                 ctypes.c_ulonglong),
        ("OutErrors",                   ctypes.c_ulonglong),
        ("OutUcastOctets",              ctypes.c_ulonglong),
        ("OutMulticastOctets",          ctypes.c_ulonglong),
        ("OutBroadcastOctets",          ctypes.c_ulonglong),
        ("OutQLen",                     ctypes.c_ulonglong),
    ]

class MIB_IPINTERFACE_ROW(ctypes.Structure):
    _fields_ = [
        ("Family",                                 ctypes.c_ushort),
        ("InterfaceLuid",                          ctypes.c_ulonglong),
        ("InterfaceIndex",                         ctypes.c_ulong),
        ("MaxReassemblySize",                      ctypes.c_ulong),
        ("InterfaceIdentifier",                    ctypes.c_ulonglong),
        ("MinRouterAdvertisementInterval",         ctypes.c_ulong),
        ("MaxRouterAdvertisementInterval",         ctypes.c_ulong),
        ("AdvertisingEnabled",                     ctypes.c_ubyte),
        ("ForwardingEnabled",                      ctypes.c_ubyte),
        ("WeakHostSend",                           ctypes.c_ubyte),
        ("WeakHostReceive",                        ctypes.c_ubyte),
        ("UseAutomaticMetric",                     ctypes.c_ubyte),
        ("UseNeighborUnreachabilityDetection",     ctypes.c_ubyte),
        ("ManagedAddressConfigurationSupported",   ctypes.c_ubyte),
        ("OtherStatefulConfigurationSupported",    ctypes.c_ubyte),
        ("AdvertiseDefaultRoute",                  ctypes.c_ubyte),
        ("RouterDiscoveryBehavior",                ctypes.c_int),
        ("DadTransmits",                           ctypes.c_ulong),
        ("BaseReachableTime",                      ctypes.c_ulong),
        ("RetransmitTime",                         ctypes.c_ulong),
        ("PathMtuDiscoveryTimeout",                ctypes.c_ulong),
        ("LinkLocalAddressBehavior",               ctypes.c_int),
        ("LinkLocalAddressTimeout",                ctypes.c_ulong),
        ("ZoneIndices",                            ctypes.c_ulong * 16),
        ("SitePrefixLength",                       ctypes.c_ulong),
        ("Metric",                                 ctypes.c_ulong),
        ("NlMtu",                                  ctypes.c_ulong),
        ("Connected",                              ctypes.c_ubyte),
        ("SupportsWakeUpPatterns",                 ctypes.c_ubyte),
        ("SupportsNeighborDiscovery",              ctypes.c_ubyte),
        ("SupportsRouterDiscovery",                ctypes.c_ubyte),
        ("ReachableTime",                          ctypes.c_ulong),
        ("TransmitOffload",                        ctypes.c_ubyte),
        ("ReceiveOffload",                         ctypes.c_ubyte),
        ("DisableDefaultRoutes",                   ctypes.c_ubyte),
    ]

# ── Route-level metrics (MIB_IPFORWARD_ROW2) ────────────────────────────
#
# The interface metric alone does not decide anything on its own.  What Windows
# actually compares when two adapters both hold a 0.0.0.0/0 route is the sum of
# the route's own metric and its interface's metric, and a route installed by
# DHCP on a freshly attached link can arrive with a metric low enough to beat a
# 9000 interface penalty outright.  That is how a standby adapter ends up
# quietly carrying a speed test while the HUD reports the other one as active:
# nothing is wrong with the counters, the traffic really is going out the other
# way.  Pinning the route metric as well removes the ambiguity at the same
# level Windows resolves it.
# Fixed-width types throughout these four, deliberately, rather than the
# c_ulong the rest of the file uses for DWORD.  c_ulong is 4 bytes under the
# Windows compiler but 8 under most others, so it is only accidentally correct;
# here it would be load-bearing.  If SOCKADDR_INET comes out the wrong size,
# IP_ADDRESS_PREFIX is 30 bytes instead of 32, every field after it in
# MIB_IPFORWARD_ROW2 shifts, and Metric reads and writes four bytes that belong
# to something else — corrupting the routing table rather than failing loudly.
class SOCKADDR_INET(ctypes.Union):
    # The Ipv6 arm is spelled as 7 uint32s rather than 28 bytes on purpose.
    # Both are 28 bytes, but a byte array would give the union 1-byte alignment
    # whereas the real SOCKADDR_IN6 contains ULONGs and so aligns to 4.
    _fields_ = [
        ("Ipv4", SOCKADDR_IN),
        ("Ipv6", ctypes.c_uint32 * 7),
        ("si_family", ctypes.c_uint16),
    ]

class IP_ADDRESS_PREFIX(ctypes.Structure):
    _fields_ = [
        ("Prefix",       SOCKADDR_INET),
        ("PrefixLength", ctypes.c_uint8),
    ]

class MIB_IPFORWARD_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid",        ctypes.c_uint64),
        ("InterfaceIndex",       ctypes.c_uint32),
        ("DestinationPrefix",    IP_ADDRESS_PREFIX),
        ("NextHop",              SOCKADDR_INET),
        ("SitePrefixLength",     ctypes.c_uint8),
        ("ValidLifetime",        ctypes.c_uint32),
        ("PreferredLifetime",    ctypes.c_uint32),
        ("Metric",               ctypes.c_uint32),
        ("Protocol",             ctypes.c_int32),
        ("Loopback",             ctypes.c_uint8),
        ("AutoconfigureAddress", ctypes.c_uint8),
        ("Publish",              ctypes.c_uint8),
        ("Immortal",             ctypes.c_uint8),
        ("Age",                  ctypes.c_uint32),
        ("Origin",               ctypes.c_int32),
    ]

class MIB_IPFORWARD_TABLE2(ctypes.Structure):
    _fields_ = [
        ("NumEntries", ctypes.c_uint32),
        ("Table",      MIB_IPFORWARD_ROW2 * 1),   # variable length
    ]

# Explicit prototypes.  Without them ctypes assumes a 32-bit int return and,
# worse, truncates the pointer-out parameter on 64-bit Python — which produces
# a plausible-looking table pointer into nothing at all.
try:
    iphlpapi.GetIpForwardTable2.argtypes = [
        ctypes.c_ushort, ctypes.POINTER(ctypes.POINTER(MIB_IPFORWARD_TABLE2)),
    ]
    iphlpapi.GetIpForwardTable2.restype  = ctypes.c_ulong
    iphlpapi.SetIpForwardEntry2.argtypes = [ctypes.POINTER(MIB_IPFORWARD_ROW2)]
    iphlpapi.SetIpForwardEntry2.restype  = ctypes.c_ulong
    iphlpapi.FreeMibTable.argtypes       = [ctypes.c_void_p]
    iphlpapi.FreeMibTable.restype        = None
    _ROUTE2_API = True
except Exception as _route2_err:
    _ROUTE2_API = False
    log.warning("Route-2 API unavailable (%s) – falling back to interface "
                "metrics only", _route2_err)

class MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest",       ctypes.c_ulong),
        ("dwForwardMask",       ctypes.c_ulong),
        ("dwForwardPolicy",     ctypes.c_ulong),
        ("dwForwardNextHop",    ctypes.c_ulong),
        ("dwForwardIfIndex",    ctypes.c_ulong),
        ("dwForwardType",       ctypes.c_ulong),
        ("dwForwardProto",      ctypes.c_ulong),
        ("dwForwardAge",        ctypes.c_ulong),
        ("dwForwardNextHopAS",  ctypes.c_ulong),
        ("dwForwardMetric1",    ctypes.c_ulong),
        ("dwForwardMetric2",    ctypes.c_ulong),
        ("dwForwardMetric3",    ctypes.c_ulong),
        ("dwForwardMetric4",    ctypes.c_ulong),
        ("dwForwardMetric5",    ctypes.c_ulong),
    ]

class MIB_IPFORWARDTABLE(ctypes.Structure):
    pass
MIB_IPFORWARDTABLE._fields_ = [
    ("dwNumEntries", ctypes.c_ulong),
    ("table",        MIB_IPFORWARDROW * 1),
]

try:
    iphlpapi.GetIpInterfaceEntry.argtypes = [ctypes.POINTER(MIB_IPINTERFACE_ROW)]
    iphlpapi.GetIpInterfaceEntry.restype  = ctypes.c_ulong
    iphlpapi.SetIpInterfaceEntry.argtypes = [ctypes.POINTER(MIB_IPINTERFACE_ROW)]
    iphlpapi.SetIpInterfaceEntry.restype  = ctypes.c_ulong
    # GetIpForwardTable takes a CALLER-ALLOCATED buffer — a single pointer.
    # The pointer-to-pointer form belongs to GetIpForwardTable2; using it here
    # makes every call return ERROR_INSUFFICIENT_BUFFER, which silently reads
    # as "no interface on this machine has a default route".
    iphlpapi.GetIpForwardTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_int
    ]
    iphlpapi.GetIpForwardTable.restype = ctypes.c_ulong
except Exception as _proto_ex:
    log.warning("IP interface entry prototyping failed: %s", _proto_ex)

# ── Asking Windows directly which interface it will use ─────────────────
#
# Every metric comparison in this file is a model of the kernel's decision.
# GetBestInterfaceEx is not a model — it IS the decision, run by the same code
# that will route the next packet.  Where the two disagree the kernel is right
# by definition, which is the whole reason for preferring it.
_BESTIF_API = False
try:
    iphlpapi.GetBestInterfaceEx.argtypes = [ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_ulong)]
    iphlpapi.GetBestInterfaceEx.restype  = ctypes.c_ulong
    _BESTIF_API = True
except Exception as _bestif_ex:
    log.warning("GetBestInterfaceEx unavailable: %s", _bestif_ex)

# GetIpInterfaceTable is how the *interface* half of the metric is read for
# every adapter at once, instead of one GetIpInterfaceEntry call per LUID.
class MIB_IPINTERFACE_TABLE(ctypes.Structure):
    _fields_ = [
        ("NumEntries", ctypes.c_ulong),
        # MIB_IPINTERFACE_ROW starts with a ULONG64, so the table is 8-byte
        # aligned and ctypes inserts the 4 bytes of padding Windows expects.
        ("Table",      MIB_IPINTERFACE_ROW * 1),
    ]

_IFTABLE_API = False
try:
    iphlpapi.GetIpInterfaceTable.argtypes = [
        ctypes.c_ushort,
        ctypes.POINTER(ctypes.POINTER(MIB_IPINTERFACE_TABLE)),
    ]
    iphlpapi.GetIpInterfaceTable.restype = ctypes.c_ulong
    _IFTABLE_API = True
except Exception as _iftab_ex:
    log.warning("GetIpInterfaceTable unavailable: %s", _iftab_ex)

try:
    _dnsapi = ctypes.windll.dnsapi
    _dnsapi.DnsFlushResolverCache.argtypes = []
    _dnsapi.DnsFlushResolverCache.restype  = ctypes.c_int
except Exception as _dns_ex:
    _dnsapi = None
    log.warning("dnsapi.dll not available: %s", _dns_ex)

class RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

# ═══════════════════════════════════════════════════════════════
#  PER-MONITOR WORK AREA
# ═══════════════════════════════════════════════════════════════
class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

class MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize",    ctypes.c_ulong),
        ("rcMonitor", RECT),
        ("rcWork",    RECT),
        ("dwFlags",   ctypes.c_ulong),
    ]

_MONITOR_DEFAULTTONEAREST = 0x00000002

def _get_work_area_for_window(hwnd: int) -> tuple[int, int, int, int] | None:
    try:
        if not hwnd:
            return None
        hmonitor = user32.MonitorFromWindow(hwnd, _MONITOR_DEFAULTTONEAREST)
        if not hmonitor:
            return None
        mi = MONITORINFO()
        mi.cbSize = ctypes.sizeof(MONITORINFO)
        if not user32.GetMonitorInfoW(hmonitor, ctypes.byref(mi)):
            return None
        return (mi.rcWork.left, mi.rcWork.top,
                mi.rcWork.right, mi.rcWork.bottom)
    except Exception as ex:
        log.debug("get_work_area_for_window failed: %s", ex)
        return None

def _get_work_area_for_cursor() -> tuple[int, int, int, int] | None:
    try:
        pt = POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        hmonitor = user32.MonitorFromPoint(pt, _MONITOR_DEFAULTTONEAREST)
        if not hmonitor:
            return None
        mi = MONITORINFO()
        mi.cbSize = ctypes.sizeof(MONITORINFO)
        if not user32.GetMonitorInfoW(hmonitor, ctypes.byref(mi)):
            return None
        return (mi.rcWork.left, mi.rcWork.top,
                mi.rcWork.right, mi.rcWork.bottom)
    except Exception as ex:
        log.debug("get_work_area_for_cursor failed: %s", ex)
        return None

def _point_on_a_monitor(x: int, y: int) -> bool:
    """True if (x, y) is on any connected display."""
    try:
        pt = POINT(int(x), int(y))
        return bool(user32.MonitorFromPoint(pt, 0))     # MONITOR_DEFAULTTONULL
    except Exception:
        return True                  # cannot tell; do not move the HUD on a guess


def get_hud_anchor(hwnd: int = 0) -> tuple[int, int, int, int]:
    rect = _get_work_area_for_window(hwnd) if hwnd else None
    if rect is None:
        rect = _get_work_area_for_cursor()
    if rect is None:
        wa = RECT()
        ctypes.windll.user32.SystemParametersInfoW(48, 0, ctypes.byref(wa), 0)
        rect = (wa.left, wa.top, wa.right, wa.bottom)
    return rect

# ═══════════════════════════════════════════════════════════════
#  WLAN API bindings (unchanged)
# ═══════════════════════════════════════════════════════════════
class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]

class DOT11_SSID(ctypes.Structure):
    _fields_ = [
        ("uSSIDLength", ctypes.c_ulong),
        ("ucSSID",      ctypes.c_ubyte * 32),
    ]

class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid",         DOT11_SSID),
        ("dot11BssType",      ctypes.c_uint),
        ("dot11Bssid",        ctypes.c_ubyte * 6),
        ("dot11PhyType",      ctypes.c_uint),
        ("uDot11PhyIndex",    ctypes.c_ulong),
        ("wlanSignalQuality", ctypes.c_ulong),
        ("ulRxRate",          ctypes.c_ulong),
        ("ulTxRate",          ctypes.c_ulong),
    ]

class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("bSecurityEnabled",     ctypes.c_int),
        ("bOneXEnabled",         ctypes.c_int),
        ("dot11AuthAlgorithm",   ctypes.c_uint),
        ("dot11CipherAlgorithm", ctypes.c_uint),
    ]

class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState",                   ctypes.c_uint),
        ("wlanConnectionMode",        ctypes.c_uint),
        ("strProfileName",            ctypes.c_wchar * 256),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes",    WLAN_SECURITY_ATTRIBUTES),
    ]

_WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7
_WLAN_API_VERSION = 2
_WLAN_INTERFACE_STATE_CONNECTED = 1

try:
    _wlanapi: ctypes.WinDLL | None = ctypes.windll.wlanapi
    _wlanapi.WlanOpenHandle.argtypes = [
        ctypes.c_ulong, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p),
    ]
    _wlanapi.WlanOpenHandle.restype = ctypes.c_ulong
    _wlanapi.WlanCloseHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _wlanapi.WlanCloseHandle.restype = ctypes.c_ulong
    _wlanapi.WlanQueryInterface.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(GUID), ctypes.c_int,
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint),
    ]
    _wlanapi.WlanQueryInterface.restype = ctypes.c_ulong
    _wlanapi.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    _wlanapi.WlanFreeMemory.restype = None
    log.debug("wlanapi.dll loaded and prototyped successfully")
except Exception as _wlan_load_err:
    _wlanapi = None
    log.warning("wlanapi.dll not available: %s", _wlan_load_err)

# The BSS list is where the radio's frequency lives — and with it the band, the
# one thing that tells "Home" on 2.4 GHz from "Home" on 5 GHz when a router
# broadcasts both under the same name.  Layout per wlanapi.h; sizeof must be 360,
# which _wlan_band checks before trusting a single field.
class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [("uRateSetLength", ctypes.c_ulong),
                ("usRateSet",      ctypes.c_ushort * 126)]

class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid",               DOT11_SSID),
        ("uPhyId",                  ctypes.c_ulong),
        ("dot11Bssid",              ctypes.c_ubyte * 6),
        ("dot11BssType",            ctypes.c_uint),
        ("dot11BssPhyType",         ctypes.c_uint),
        ("lRssi",                   ctypes.c_long),
        ("uLinkQuality",            ctypes.c_ulong),
        ("bInRegDomain",            ctypes.c_ubyte),
        ("usBeaconPeriod",          ctypes.c_ushort),
        ("ullTimestamp",            ctypes.c_ulonglong),
        ("ullHostTimestamp",        ctypes.c_ulonglong),
        ("usCapabilityInformation", ctypes.c_ushort),
        ("ulChCenterFrequency",     ctypes.c_ulong),
        ("wlanRateSet",             WLAN_RATE_SET),
        ("ulIeOffset",              ctypes.c_ulong),
        ("ulIeSize",                ctypes.c_ulong),
    ]

class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [("dwTotalSize",     ctypes.c_ulong),
                ("dwNumberOfItems", ctypes.c_ulong),
                ("wlanBssEntries",  WLAN_BSS_ENTRY * 1)]

_WLAN_BSS_API = False
if _wlanapi is not None:
    try:
        _wlanapi.WlanGetNetworkBssList.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(GUID), ctypes.c_void_p, ctypes.c_int,
            ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(WLAN_BSS_LIST)),
        ]
        _wlanapi.WlanGetNetworkBssList.restype = ctypes.c_ulong
        _WLAN_BSS_API = ctypes.sizeof(WLAN_BSS_ENTRY) == 360
    except Exception as _bss_ex:
        log.debug("WlanGetNetworkBssList unavailable: %s", _bss_ex)


def _parse_guid_str(s: str) -> GUID | None:
    try:
        s = s.strip().strip("{}")
        parts = s.split("-")
        if len(parts) != 5:
            return None
        g = GUID()
        g.Data1 = int(parts[0], 16)
        g.Data2 = int(parts[1], 16)
        g.Data3 = int(parts[2], 16)
        data4_bytes = bytes.fromhex(parts[3] + parts[4])
        for i, b in enumerate(data4_bytes):
            g.Data4[i] = b
        return g
    except (ValueError, IndexError):
        return None

# ═══════════════════════════════════════════════════════════════
#  GHOST WINDOW
# ═══════════════════════════════════════════════════════════════
_GWL_EXSTYLE       = -20
_WS_EX_NOACTIVATE  = 0x08000000
_WS_EX_TOOLWINDOW  = 0x00000080
_WS_EX_TOPMOST     = 0x00000008
_GA_ROOT           = 2

# SetWindowPos
_HWND_TOPMOST   = -1
_SWP_NOSIZE     = 0x0001
_SWP_NOMOVE     = 0x0002
_SWP_NOACTIVATE = 0x0010
_PIN_FLAGS      = _SWP_NOMOVE | _SWP_NOSIZE | _SWP_NOACTIVATE


def _root_hwnd(win: tk.Misc) -> int:
    """The real top-level HWND behind a Tk widget.

    Tk's own window is a child; styles and z-order have to be applied to its
    root ancestor or they are silently applied to something the window manager
    does not stack.
    """
    try:
        child = win.winfo_id()
        return ctypes.windll.user32.GetAncestor(child, _GA_ROOT) or child
    except Exception:
        return 0


def keep_out_of_alt_tab(win: tk.Misc) -> None:
    """Mark the window as a tool window and never-activate.

    WS_EX_TOOLWINDOW takes it out of the Alt+Tab list, which matters for two
    reasons: a HUD in the task switcher is noise, and — more usefully — a
    window that is never a switch target is never the one Windows demotes when
    something else is switched to.  WS_EX_NOACTIVATE stops it stealing focus
    when it is re-stacked, so pinning it does not interrupt typing.
    """
    hwnd = _root_hwnd(win)
    if not hwnd:
        return
    try:
        style = ctypes.windll.user32.GetWindowLongW(hwnd, _GWL_EXSTYLE)
        ctypes.windll.user32.SetWindowLongW(
            hwnd, _GWL_EXSTYLE,
            style | _WS_EX_TOOLWINDOW | _WS_EX_NOACTIVATE | _WS_EX_TOPMOST,
        )
    except Exception as ex:
        log.debug("keep_out_of_alt_tab failed: %s", ex)


def pin_topmost(win: tk.Misc) -> None:
    """Put the window back on top without giving it focus.

    -topmost is set once at creation and is not sticky: any other window that
    also asks to be topmost — an installer, a media player, a game going
    fullscreen — is placed above it and stays there.  Re-issuing the request
    is the only thing that reliably holds the position, and with SWP_NOACTIVATE
    it costs nothing visible: no focus change, no flicker, no click stolen.
    """
    hwnd = _root_hwnd(win)
    if not hwnd:
        return
    try:
        ctypes.windll.user32.SetWindowPos(hwnd, _HWND_TOPMOST, 0, 0, 0, 0, _PIN_FLAGS)
    except Exception:
        pass


class _RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long)]


def _foreground_is_fullscreen() -> bool:
    """True when the focused window covers a whole monitor.

    A fullscreen-exclusive app is the one case where a plain topmost request
    can lose, so it is worth spending a slightly harder re-pin on — but only
    then, which is why this check exists instead of simply pinning constantly.
    """
    try:
        u32 = ctypes.windll.user32
        fg  = u32.GetForegroundWindow()
        if not fg:
            return False
        rect = _RECT()
        if not u32.GetWindowRect(fg, ctypes.byref(rect)):
            return False
        # Measured against the monitor the window is actually on.  The primary
        # monitor's size misjudged a fullscreen game on a second display of a
        # different resolution, in both directions.
        mi = MONITORINFO()
        mi.cbSize = ctypes.sizeof(MONITORINFO)
        hmon = u32.MonitorFromWindow(fg, _MONITOR_DEFAULTTONEAREST)
        if hmon and u32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            sw = mi.rcMonitor.right - mi.rcMonitor.left
            sh = mi.rcMonitor.bottom - mi.rcMonitor.top
        else:
            sw = u32.GetSystemMetrics(0)
            sh = u32.GetSystemMetrics(1)
        return ((rect.right - rect.left) >= sw and (rect.bottom - rect.top) >= sh)
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════
#  ADAPTER DISCOVERY
# ═══════════════════════════════════════════════════════════════
# Six places ask Windows for the full adapter list, and the radar alone does it
# twice a second.  Each call is two round trips into iphlpapi plus an allocation.
# The list cannot meaningfully change inside 200ms — that is well under the
# radar's own 500ms cadence — so a short cache removes the repeats without any
# component ever seeing staler data than it already tolerates.
_ADAPTER_CACHE_TTL = 0.20
_adapters_cache: dict = {}
_adapters_cache_lock = threading.Lock()


def _get_adapters_buf(all_interfaces: bool = False,
                      max_age: float = _ADAPTER_CACHE_TTL) -> ctypes.Array:
    """Snapshot of the IPv4 adapter list.

    Pass all_interfaces=True to include adapters that are administratively
    disabled.  The default enumeration hides them entirely — which makes an
    adapter this tool switched off on exit invisible on the next launch, and so
    impossible to switch back on.
    """
    now = time.monotonic()
    if max_age > 0:
        with _adapters_cache_lock:
            hit = _adapters_cache.get(all_interfaces)
        if hit and (now - hit[0]) < max_age:
            return hit[1]

    # INCLUDE_GATEWAYS is not optional: without it FirstGatewayAddress is NULL
    # for every adapter, so no gateway was ever learned — the fallback for
    # networks that block public DNS (which asks the gateway) could never run,
    # and forcing a default route had to launch PowerShell to find one.
    flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS
    if all_interfaces:
        flags |= GAA_FLAG_INCLUDE_ALL_INTERFACES
    # Sized and filled in a loop, as the documentation prescribes.  The list
    # can grow between the two calls — a dock waking, a phone enumerating —
    # and a single attempt then fails with ERROR_BUFFER_OVERFLOW, which every
    # caller reads as "no adapters at all" for that pass.
    size = ctypes.c_ulong(16384)
    ret  = ERROR_BUFFER_OVERFLOW
    buf  = None
    for _attempt in range(4):
        buf = ctypes.create_string_buffer(size.value + 4096)
        size.value = len(buf)
        ret = iphlpapi.GetAdaptersAddresses(AF_INET, flags, None, buf, ctypes.byref(size))
        if ret != ERROR_BUFFER_OVERFLOW:
            break
    if ret != NO_ERROR:
        raise OSError(f"GetAdaptersAddresses returned {ret}")
    with _adapters_cache_lock:
        _adapters_cache[all_interfaces] = (time.monotonic(), buf)
    return buf

# ═══════════════════════════════════════════════════════════════
#  ADAPTER ROLES
#
#  Roles must not be decided by sorting adapter names.  Two failure modes make
#  that approach unworkable:
#
#    * The Hyper-V switch "vEthernet (Default Switch)" is IfType 6 and does not
#      contain the word "Virtual", so a naive name filter lets it through and it
#      becomes the wired line — one that can never carry a default route.
#    * An adapter this tool disabled on exit is invisible to the next launch, so
#      any name-based lookup for it is a guess.
#
#  Each role is therefore pinned to a hardware (MAC) address and remembered on
#  disk, so identity survives reboots, renames, and being switched off.
# ═══════════════════════════════════════════════════════════════
_CFG_PATH = os.path.join(_app_dir(), "sparenet_settings.json")
# Before the project was named SpareNet its settings file was hud_adapters.json.
# Carry an existing one over rather than start again from nothing: it holds the
# adapter roles and the record of which adapters had IPv6 switched off, which
# a crashed session needs to put things back.
_LEGACY_CFG_PATH = os.path.join(_app_dir(), "hud_adapters.json")
if not os.path.exists(_CFG_PATH) and os.path.exists(_LEGACY_CFG_PATH):
    try:
        os.replace(_LEGACY_CFG_PATH, _CFG_PATH)
    except OSError:
        _CFG_PATH = _LEGACY_CFG_PATH      # keep using the old file rather than lose it

_VIRTUAL_MARKERS = (
    "vethernet", "virtual", "hyper-v", "vmware", "virtualbox", "vbox",
    "loopback", "bluetooth", "local area connection*", "tap-", "tap adapter",
    "wintun", "wireguard", "npcap", "wsl", "docker", "zerotier", "tailscale",
    "teredo", "isatap", "pseudo", "vpn", "openvpn", "wan miniport",
)


def _machine_id() -> str:
    """A stable identifier for this computer.

    Windows' MachineGuid is created at install time and never changes, so it
    tells two laptops apart even if they have the same name.  Falls back to the
    computer name if the key is unreadable.
    """
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Cryptography", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            guid, _ = winreg.QueryValueEx(key, "MachineGuid")
            if guid:
                return str(guid)
    except Exception:
        pass
    return os.environ.get("COMPUTERNAME") or "unknown-machine"


_MACHINE_ID = _machine_id()


def _read_all_cfg() -> tuple[dict, bool]:
    """(whole config file, damaged?).  A missing file is not damage."""
    try:
        with open(_CFG_PATH, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return {}, False
    except Exception:
        return {}, True
    if not isinstance(cfg, dict):
        return {}, True
    if not isinstance(cfg.get("machines", {}), dict):
        cfg["machines"] = {}
    return cfg, False


def _load_all_cfg() -> dict:
    return _read_all_cfg()[0]


def _write_cfg_atomic(allcfg: dict) -> None:
    """Replace the config file in one step.

    Written to a temporary file beside it and renamed over the original, so
    the file on disk is always either the old version or the new one.  A
    plain open('w') truncates first: a crash, a full disk or a second writer
    landing in that moment left an empty or half-written file — and with it
    went the list of adapters this tool had switched off, which is the only
    record of what must be switched back on.
    """
    tmp = f"{_CFG_PATH}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(allcfg, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, _CFG_PATH)
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


_cfg_cache: dict | None = None
_cfg_lock = threading.RLock()


def _load_cfg() -> dict:
    """This machine's slice of the config file.

    Everything is namespaced per machine so the whole folder can be copied to a
    second laptop — or run from a USB stick — without one machine's hardware
    addresses confusing the other.  Older single-machine files are migrated on
    first read.
    """
    global _cfg_cache
    with _cfg_lock:
        if _cfg_cache is not None:
            # A deep copy, so a caller mutating what it gets back — including
            # the nested role and SSID tables — cannot corrupt the cache.
            # Several callers edit the result before saving it.
            return copy.deepcopy(_cfg_cache)

        allcfg = _load_all_cfg()
        if "machines" not in allcfg and ("roles" in allcfg or "disabled_by_hud" in allcfg):
            legacy = {k: allcfg[k] for k in ("roles", "disabled_by_hud", "preferred_ssid")
                      if k in allcfg}
            allcfg = {"version": 2, "machines": {_MACHINE_ID: legacy}}
            try:
                _write_cfg_atomic(allcfg)
                log.info("Migrated adapter config to per-machine format")
            except Exception:
                pass
        cfg = (allcfg.get("machines") or {}).get(_MACHINE_ID, {})
        if not isinstance(cfg, dict):
            cfg = {}
        _cfg_cache = cfg
        return copy.deepcopy(cfg)


def _save_cfg(cfg: dict) -> None:
    """Write this machine's slice back, leaving every other machine's alone.

    Serialised under _cfg_lock: the hot-plug, SSID, profile and exit paths all
    save, from different threads, and two read-modify-write cycles interleaving
    would let one silently discard the other's change.
    """
    global _cfg_cache
    with _cfg_lock:
        # The in-memory copy is updated first and unconditionally.  If the disk
        # write then fails — a read-only USB stick, a locked folder — this
        # session still behaves consistently on what it decided; only the
        # next launch loses it, and the warning below says so.
        cfg = copy.deepcopy(cfg)
        cfg["computer_name"] = os.environ.get("COMPUTERNAME") or ""
        _cfg_cache = copy.deepcopy(cfg)
        try:
            allcfg, damaged = _read_all_cfg()
            if damaged and os.path.exists(_CFG_PATH):
                # Do not overwrite a file we could not read without keeping it:
                # it may hold other machines' sections, and the reason it is
                # unreadable is worth being able to look at.
                keep = f"{_CFG_PATH}.damaged-{time.strftime('%Y%m%d-%H%M%S')}"
                try:
                    os.replace(_CFG_PATH, keep)
                except OSError:
                    shutil.copyfile(_CFG_PATH, keep)   # raises if this fails too:
                                                       # then nothing is overwritten
                log.warning("Config file was unreadable – kept as %s and "
                            "starting a fresh one", os.path.basename(keep))
            allcfg.setdefault("version", 2)
            allcfg.setdefault("machines", {})
            allcfg["machines"][_MACHINE_ID] = cfg
            _write_cfg_atomic(allcfg)
            _cfg_unsaved[0] = False
        except Exception as ex:
            _cfg_unsaved[0] = True
            log.warning("Could not write %s: %s", _CFG_PATH, ex)


# True while the in-memory config is ahead of the file because a write failed.
# Callers that skip "unchanged" saves must not skip them then: the change the
# file is missing — the re-enable list, above all — would never reach disk.
_cfg_unsaved = [False]


def _cfg_update(fn) -> bool:
    """Load, change, save — as ONE step under _cfg_lock.

    `fn(cfg)` edits this machine's config in place.  Several threads keep
    fields here (roles, the re-enable list, the dongle's home network, the
    profile), and a separate load ... save in each let one thread's save put
    back a stale copy of a field another had just written.  Saved only if
    something changed, or if the previous write never reached the disk.
    """
    with _cfg_lock:
        cfg = _load_cfg()
        before = copy.deepcopy(cfg)
        fn(cfg)
        if cfg == before and not _cfg_unsaved[0]:
            return False
        _save_cfg(cfg)
        return True


def _is_virtual(*texts: str) -> bool:
    blob = " ".join(t.lower() for t in texts if t)
    return any(m in blob for m in _VIRTUAL_MARKERS)


def _ps_json(cmd: str, timeout: int = 12):
    """Run PowerShell and parse its JSON output.  Returns None on any failure."""
    try:
        r = subprocess.run(
            _ps_argv(cmd),
            capture_output=True, timeout=timeout, creationflags=_CREATE_NO_WINDOW,
        )
        # Decoded here rather than with text=True: that would use the ANSI code
        # page, and the output is UTF-8 (see _PS_UTF8).  utf-8-sig because some
        # hosts prepend a byte-order mark once the encoding is switched.
        out = (r.stdout or b"").decode("utf-8-sig", errors="replace").strip()
        if not out:
            return None
        data = json.loads(out)
        if isinstance(data, list):
            return [d for d in data if isinstance(d, dict)]
        return [data] if isinstance(data, dict) else None
    except Exception as ex:
        log.debug("_ps_json failed: %s", ex)
        return None


def _norm_mac(mac: str) -> str:
    return "".join(c for c in (mac or "").upper() if c in "0123456789ABCDEF")


def _inventory() -> list[dict]:
    """Every real physical NIC on the box, enabled or not.

    Get-NetAdapter -Physical is authoritative: it excludes Hyper-V switches and
    every other pseudo-adapter, it lists disabled devices, and PnPDeviceID tells
    us whether a device hangs off USB or off the mainboard -- which is how we
    tell the built-in Wi-Fi from the Wi-Fi dongle without guessing from names.
    """
    rows = _ps_json(
        "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
        "Select-Object Name,InterfaceDescription,MacAddress,Status,"
        "InterfaceIndex,PnPDeviceID,MediaType | ConvertTo-Json -Compress"
    )
    inv: list[dict] = []
    if rows:
        for r in rows:
            name = r.get("Name") or ""
            desc = r.get("InterfaceDescription") or ""
            if not name or _is_virtual(name, desc):
                continue
            pnp   = (r.get("PnPDeviceID") or "").upper()
            media = (r.get("MediaType") or "")
            inv.append({
                "name":    name,
                "desc":    desc,
                "mac":     _norm_mac(r.get("MacAddress") or ""),
                "status":  r.get("Status") or "",
                "idx":     int(r.get("InterfaceIndex") or 0),
                "usb":     pnp.startswith("USB\\") or "\\USB\\" in pnp or "USBSTOR" in pnp,
                "wifi":    ("802.11" in media) or ("wi-fi" in desc.lower())
                           or ("wireless" in desc.lower()),
            })
    if inv:
        return inv

    # Fallback: ctypes enumeration including disabled interfaces.
    log.warning("Get-NetAdapter inventory unavailable - falling back to ctypes enum")
    try:
        buf  = _get_adapters_buf(all_interfaces=True)
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            c    = addr.contents
            name = c.FriendlyName or ""
            desc = c.Description or ""
            if name and not _is_virtual(name, desc):
                n   = min(int(c.PhysicalAddressLength), 8)
                mac = "".join(f"{c.PhysicalAddress[i] & 0xFF:02X}" for i in range(n))
                inv.append({
                    "name": name, "desc": desc, "mac": mac,
                    "status": "Up" if c.OperStatus == 1 else "Down",
                    "idx": int(c.IfIndex),
                    "usb": "usb" in desc.lower(),
                    "wifi": c.IfType == 71,
                })
            addr = c.Next
    except Exception as ex:
        log.error("ctypes inventory failed: %s", ex)
    return inv


# Descriptions that mean "a phone is sharing its connection over the cable".
# Android and iPhone present completely differently, and neither is guaranteed,
# so this is a hint used for labelling and for tether housekeeping — never for
# deciding whether an adapter is usable.
_TETHER_MARKERS = (
    "remote ndis",            # Android USB tethering (RNDIS)
    "rndis",
    "usb ethernet/rndis",
    "apple mobile device",    # iPhone / iPad over USB
    "iphone",
    "ipad",
    "samsung",                # some Samsung tether drivers name themselves
    "huawei",
    "xiaomi",
    "mtp",
    "ncm",                    # USB NCM tethering, newer Android
    "cdc ethernet",
)


def _tether_kind(desc: str) -> str:
    """'apple', 'android', or '' — used only for tidy-up and labelling."""
    d = (desc or "").lower()
    if any(m in d for m in ("apple mobile device", "iphone", "ipad")):
        return "apple"
    if any(m in d for m in ("remote ndis", "rndis", "ncm", "cdc ethernet",
                            "samsung", "huawei", "xiaomi")):
        return "android"
    return ""


def _is_tether(a: dict) -> bool:
    return bool(a.get("usb")) and any(m in (a.get("desc") or "").lower()
                                      for m in _TETHER_MARKERS)


def _assign_roles(inv: list[dict], pins: dict | None = None) -> dict[str, dict]:
    """Fill three slots from whatever hardware this machine actually has.

        wifi  the main wireless card    (built-in preferred over USB)
        eth   the wired / tethered line (a phone over USB preferred, then any
                                         other wired adapter, then built-in NIC)
        usb   the spare                 (a wireless dongle if there is one,
                                         otherwise any leftover adapter)

    Nothing here knows about a particular vendor.  Classification uses only
    three facts Windows reports for every adapter: is it wireless, does it hang
    off USB, and is it currently connected.  A machine with no dongle simply
    leaves that slot empty and the HUD shows two buttons instead of three.

    `pins` (the remembered assignment) only break ties: within the same kind of
    hardware, connected first, then the one this slot had last time.  They used
    to be applied FIRST and unconditionally, so a slot remembered for a
    built-in Ethernet port with no cable in it was held for that port while an
    iPhone that was actually carrying the internet got no slot at all — and the
    HUD said "No connection" on a laptop that was online.
    """
    pinned_to: dict[str, str] = {}
    for prole, rec in (pins or {}).items():
        if isinstance(rec, dict):
            pm = _norm_mac(str(rec.get("mac") or ""))
            if pm:
                pinned_to.setdefault(pm, prole)

    def rank(a):                       # connected hardware wins a tie
        return (a.get("status") != "Up", a.get("name") or "")

    wifi_builtin = sorted([a for a in inv if a["wifi"] and not a["usb"]], key=rank)
    wifi_usb     = sorted([a for a in inv if a["wifi"] and a["usb"]], key=rank)
    tethers      = sorted([a for a in inv if not a["wifi"] and _is_tether(a)], key=rank)
    wired_usb    = sorted([a for a in inv if not a["wifi"] and a["usb"]
                           and not _is_tether(a)], key=rank)
    wired_pci    = sorted([a for a in inv if not a["wifi"] and not a["usb"]], key=rank)

    roles: dict[str, dict] = {}
    taken: set[str] = set()

    def take(role, pool):
        # Connected first, then whichever had this slot last time, then name.
        pool = sorted(pool, key=lambda a: (a.get("status") != "Up",
                                           pinned_to.get(a["mac"]) != role,
                                           a.get("name") or ""))
        for a in pool:
            if a["mac"] and a["mac"] in taken:
                continue
            roles[role] = a
            if a["mac"]:
                taken.add(a["mac"])
            return True
        return False

    # Main wireless: built-in first, else a dongle rather than nothing.
    take("wifi", wifi_builtin) or take("wifi", wifi_usb)

    # Wired line: a phone first, then a USB network adapter, then a built-in NIC.
    take("eth", tethers) or take("eth", wired_usb) or take("eth", wired_pci)

    # Spare: a wireless dongle is the natural third line.  Failing that, take
    # whatever real adapter is still unclaimed rather than leaving the slot
    # empty — on a machine with two Ethernet ports that is still a usable path.
    (take("usb", wifi_usb) or take("usb", wifi_builtin)
     or take("usb", wired_usb) or take("usb", tethers) or take("usb", wired_pci))

    return roles


def _restore_adapters_we_disabled() -> None:
    """Switch back on exactly the adapters this tool switched off last time.

    This is the fix for "the USB never turns back on".  We only ever touch
    devices whose MAC we ourselves recorded in sparenet_settings.json on exit, so an
    adapter the user disabled deliberately is left alone.
    """
    if not _IS_ADMIN:
        return                      # never clear the list from an unelevated pass
    cfg0 = _load_cfg()
    macs = _mac_list(cfg0.get("disabled_by_hud"))
    # Also the adapters remembered for the two slots this tool ever switches
    # off (the dongle and the tether), whether or not the record above still
    # names them.  The record can be lost — a deleted or replaced config file,
    # a session that died before writing it — and the dongle then stayed
    # switched off in Device Manager for good.  Launching the tool means its
    # lines are wanted, so they are switched back on.
    pins = cfg0.get("roles") if isinstance(cfg0.get("roles"), dict) else {}
    macs = _mac_list(macs + [str((pins.get(r) or {}).get("mac") or "")
                             for r in ("usb", "eth") if isinstance(pins.get(r), dict)])
    if not macs:
        return
    log.info("Startup: switching on %d adapter(s) this tool manages, if any is "
             "disabled", len(macs))
    res = _reenable_adapters(macs, timeout=30)
    if res is None:
        # PowerShell itself failed.  That says nothing about the adapters, so
        # every one of them stays queued — dropping them here is how a dongle
        # ends up disabled for good.
        log.warning("Startup: could not query adapters – all %d stay queued for "
                    "re-enable", len(macs))
        missing = macs
    else:
        present, enabled, still_off = res
        for name, mac in enabled:
            log.info("Startup: re-enabled '%s' (%s)", name, mac)
        for mac in still_off:
            log.warning("Startup: %s is present but would not switch on – will "
                        "keep trying", mac)
        # Present and on = done.  Absent, or present but refusing = keep it.
        missing = [m for m in macs if m not in present or m in still_off]
    if missing:
        # A phone that is currently unplugged, most likely.  Keep it on the list
        # so it still gets switched back on the next time it appears, instead of
        # being stranded disabled forever.
        log.warning("Startup: %d recorded adapter(s) not switched back on yet – "
                    "still queued: %s", len(missing), ", ".join(missing))
    with _pending_lock:
        _pending_reenable.clear()
        _pending_reenable.update(missing)
    # Give the stack a moment to bring the NICs up and pull DHCP.
    time.sleep(2.0)
    _cfg_update(lambda c: c.__setitem__("disabled_by_hud", missing))


# Adapters this tool switched off in an earlier session that have not been
# switched back on yet — normally a phone or dongle that is not plugged in.
# Held in memory rather than re-read from disk, because the on-disk list is
# rewritten at launch with what WILL be switched off at exit (the deadman needs
# that), and treating that forward-looking list as "still to re-enable" made
# the hot-plug thread launch PowerShell every few seconds all session long, and
# switch the dongle straight back on if the user turned it off on purpose.
_pending_reenable: set[str] = set()
_pending_lock = threading.Lock()


def _mac_list(raw) -> list[str]:
    """Normalised, de-duplicated MACs from whatever the config file holds.

    The config sits beside the program with ordinary file permissions, and
    these values are spliced into an elevated PowerShell command.  Reducing
    each to hex digits is what keeps a hand-edited or tampered entry from
    becoming code.
    """
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    for m in raw:
        n = _norm_mac(m) if isinstance(m, str) else ""
        if len(n) >= 12 and n not in out:
            out.append(n)
    return out


def _mac_array_ps(macs) -> str:
    """A PowerShell array literal of MACs.  Only ever hex digits inside."""
    return "@(" + ",".join("'" + _norm_mac(m) + "'" for m in macs if _norm_mac(m)) + ")"


# PowerShell fragment: the normalised MAC of adapter object $a.
_PS_MAC_OF_A = "(($a.MacAddress -replace '[^0-9A-Fa-f]','').ToUpper())"


def _reenable_adapters(macs, timeout: int = 25):
    """Switch on any of `macs` that is present and disabled.

    Returns (present MACs, [(name, mac) switched on], MACs still disabled), or
    None if PowerShell could not be run at all.  Adapters are handed to
    Enable-NetAdapter through the pipeline, never by -Name: -Name is a wildcard
    pattern, so an adapter called "Ethernet [USB]" would not even match itself.
    """
    macs = _mac_list(list(macs))
    if not macs:
        return set(), [], set()
    rows = _ps_json(
        # -IncludeHidden, because a USB adapter that was switched off, unplugged
        # and plugged back in does not come back as "Disabled".  Windows lists
        # it as "Not Present" — invisible to -Physical — while the device
        # itself sits in Device Manager, present and disabled.  Nothing found
        # it, so the dongle never got its tile again.  That case is switched
        # on at the device (Enable-PnpDevice); one that is really unplugged has
        # no present device and is skipped.
        "$want = " + _mac_array_ps(macs) + "; $r = @(); $seen = @(); "
        "foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | "
        "                 Where-Object { $_.HardwareInterface -and $_.MacAddress })) { "
        "  $m = " + _PS_MAC_OF_A + "; "
        "  if (($want -contains $m) -and -not ($seen -contains $m)) { "
        "    $was = [string]$a.Status; $now = $was; "
        "    if ($was -eq 'Not Present') { "
        "      $d = $null; if ($a.PnPDeviceID) { $d = Get-PnpDevice -InstanceId $a.PnPDeviceID "
        "-PresentOnly -ErrorAction SilentlyContinue }; "
        "      if (-not $d -or [string]$d.Problem -ne 'CM_PROB_DISABLED') { continue }; "
        "      $was = 'Disabled'; $now = 'Disabled'; "
        "      $d | Enable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue; "
        "      Start-Sleep -Milliseconds 2500 } "
        "    elseif ($was -eq 'Disabled') { "
        "      $a | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue } "
        "    if ($was -eq 'Disabled') { "
        "      $b = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
        "             Where-Object { (($_.MacAddress -replace '[^0-9A-Fa-f]','').ToUpper()) -eq $m }); "
        "      if ($b.Count -gt 0) { $now = [string]$b[0].Status } } "
        "    $seen += $m; "
        "    $r += [pscustomobject]@{mac=$m; name=[string]$a.Name; was=$was; now=$now} } } "
        "[pscustomobject]@{ok=1; items=@($r)} | ConvertTo-Json -Compress -Depth 4",
        timeout=timeout,
    )
    payload = rows[0] if rows else None
    if not isinstance(payload, dict) or "ok" not in payload:
        return None
    items = payload.get("items") or []
    if isinstance(items, dict):              # PowerShell collapses a 1-item array
        items = [items]
    present: set[str] = set()
    enabled: list[tuple[str, str]] = []
    still_off: set[str] = set()
    for row in items:
        if not isinstance(row, dict):
            continue
        mac = _norm_mac(str(row.get("mac") or ""))
        if not mac:
            continue
        present.add(mac)
        was, now = str(row.get("was") or ""), str(row.get("now") or "")
        if was == "Disabled":
            if now == "Disabled":
                still_off.add(mac)
            else:
                enabled.append((str(row.get("name") or "?"), mac))
    return present, enabled, still_off


def auto_discover_adapters() -> tuple[str, str, str] | None:
    """Return (wifi_name, eth_name, usb_name), pinned by MAC across restarts.

    None means no inventory could be taken at all.  That is "unknown", not
    "nothing is plugged in", and the caller decides what to keep: a hot-plug
    rescan keeps the roles it already has rather than wiping three working
    tiles over one failed PowerShell launch.
    """
    global _RUNTIME_ROLES
    try:
        inv = _inventory()
        if not inv:
            log.error("No physical adapters found")
            return None

        by_mac = {a["mac"]: a for a in inv if a["mac"]}
        cfg    = _load_cfg()
        saved  = cfg.get("roles", {}) if isinstance(cfg.get("roles"), dict) else {}

        # Every present adapter competes for the slots on what it IS and
        # whether it is connected; the remembered assignment only breaks ties
        # (see _assign_roles).  One adapter can never hold two slots.
        roles = _assign_roles(inv, saved)

        # MERGE, never overwrite.  Unplug the phone and the tether disappears
        # from the inventory; rewriting the file from what is present right now
        # would erase its pin, so plugging it back in later would land it in a
        # different role, or none.  Absent hardware keeps its slot.
        #
        # That includes the case where something else is standing in for it
        # today.  A dock's Ethernet filling the cable slot while the phone is
        # unplugged is fine for this session, but writing the dock over the
        # phone's pin meant the phone, once back, found its slot taken and was
        # never shown again.  A stand-in is used, not remembered.
        merged = dict(saved) if isinstance(saved, dict) else {}
        for role, a in roles.items():
            pinned = saved.get(role) if isinstance(saved.get(role), dict) else None
            pinned_mac = _norm_mac(str(pinned.get("mac") or "")) if pinned else ""
            if pinned_mac and pinned_mac != a["mac"] and pinned_mac not in by_mac:
                log.info("Role %s: '%s' is standing in for pinned %s (not present) "
                         "– the pin is kept", role, a["name"], pinned_mac)
                continue
            merged[role] = {"mac": a["mac"], "name": a["name"], "desc": a["desc"]}
        cfg["roles"] = merged

        # What is actually in each role right now, for the exit tidy-up and
        # the deadman.  Unlike the pins above this never names absent hardware.
        # Rebound, not edited in place, so a thread iterating the old table
        # (the deadman being re-armed, say) never sees it half-rebuilt.
        _RUNTIME_ROLES = {r: dict(a) for r, a in roles.items()}

        chosen = [a["name"] for a in roles.values()]
        if len(set(chosen)) != len(chosen):
            log.error("Two roles resolved to the same adapter name %s – the HUD "
                      "cannot tell them apart.  Delete %s and relaunch to redetect.",
                      chosen, os.path.basename(_CFG_PATH))

        for role in ("wifi", "eth", "usb"):
            a = roles.get(role)
            if a:
                kind = _tether_kind(a["desc"])
                log.info("Role %-4s (tile '%s') -> '%s' [%s] mac=%s status=%s bus=%s%s",
                         role, _slot_label(role), a["name"], a["desc"], a["mac"],
                         a["status"], "USB" if a["usb"] else "internal",
                         f" tether={kind}" if kind else "")
            else:
                log.info("Role %-4s -> not present on this machine "
                         "(the HUD will simply show one button fewer)", role)

        # Remember how the wired line is shared, so exit tidy-up can be specific
        # instead of assuming an iPhone.
        #
        # Read from the MERGED record, not from what happens to be plugged in
        # right now.  An iPhone that is currently unplugged is exactly the case
        # where this matters: derived from live hardware it resolves to "", the
        # Apple helper service is then never started at launch, and the phone
        # does not enumerate when you do plug it in — which is the "several
        # tries of unplug and replug" symptom.  And it has to be SAVED: this
        # was being written to a dict that was never persisted, so the value
        # has never once survived to the next launch.
        eth_desc = (merged.get("eth") or {}).get("desc", "")
        kind_now = _tether_kind(eth_desc)
        # Saved once, and only when something actually changed (_cfg_update
        # checks).  This runs on every hot-plug event — a VPN connecting is one
        # — and rewriting an unchanged file each time is churn for nothing.
        _cfg_update(lambda c: c.update(roles=merged, tether_kind=kind_now))

        return _role_names(roles, merged)
    except Exception as ex:
        log.error("auto_discover_adapters failed: %s", ex, exc_info=True)
        return None


# Role -> the inventory record of the adapter filling it THIS session.  Only
# present hardware; see auto_discover_adapters.
_RUNTIME_ROLES: dict[str, dict] = {}

_DEFAULT_ROLE_NAMES = {"wifi": "Wi-Fi", "eth": "Ethernet", "usb": "Wi-Fi 2"}


def _absent_role_name(role: str) -> str:
    """A name for an empty role that can never be a real adapter's name."""
    return f"(no {role} adapter)"


def _role_names(roles: dict, pins: dict) -> tuple[str, str, str]:
    """(wifi, eth, usb) names, guaranteed distinct.

    Every role is looked up by name all over the program — the routing tables
    are dicts keyed by it — so two roles sharing a name is not cosmetic: the
    second silently overwrites the first, and on a machine whose only Wi-Fi is
    a dongle called "Wi-Fi 2" that meant the empty spare slot's fallback name
    ("Wi-Fi 2") shadowed the real Wi-Fi and it could never be switched to.

    A present adapter uses its own name.  An empty role uses the last name its
    pinned hardware had, so a returning phone is recognised the moment it
    appears, but only if no other role already answers to that name;
    otherwise it gets a placeholder that matches nothing.
    """
    taken = {a.get("name") for a in roles.values() if a.get("name")}
    out: dict[str, str] = {}
    for role in ("wifi", "eth", "usb"):
        a = roles.get(role)
        if a and a.get("name"):
            out[role] = a["name"]
            continue
        pin = pins.get(role) if isinstance(pins.get(role), dict) else {}
        cand = str(pin.get("name") or "") or (
            _DEFAULT_ROLE_NAMES[role] if not pins else "")
        if not cand or cand in taken or cand in out.values():
            cand = _absent_role_name(role)
        out[role] = cand
    return out["wifi"], out["eth"], out["usb"]

# ═══════════════════════════════════════════════════════════════
#  CONFIG & CONSTANTS
# ═══════════════════════════════════════════════════════════════
# Power the dongle and tether back on BEFORE discovery runs, otherwise the
# inventory describes a machine with two adapters missing.
#
# And before even that, wake the Apple helper if this machine has ever used an
# iPhone tether.  It is ordered first on purpose: an iPhone already plugged in
# at launch presents no network adapter until that service is running, so
# starting it afterwards means the very inventory we are about to take is
# taken blind, and the phone lands in no role at all.
def _prestart_tether_helper() -> None:
    if (_load_cfg().get("tether_kind") or "").lower() != "apple":
        return
    if not _IS_ADMIN:
        return
    log.info("Startup: this machine tethers over an iPhone – making sure the "
             "Apple Mobile Device Service is up before taking inventory")
    _ps("$svc = Get-Service 'Apple Mobile Device Service' -EA SilentlyContinue; "
        "if ($svc) { "
        "  if ($svc.StartType -eq 'Disabled') { Set-Service 'Apple Mobile Device Service' "
        "-StartupType Automatic -EA SilentlyContinue }; "
        "  if ($svc.Status -ne 'Running') { Start-Service 'Apple Mobile Device Service' "
        "-EA SilentlyContinue } }",
        timeout=25)
    time.sleep(1.5)


# The three role names.  These are placeholders until _bootstrap() runs the
# real discovery; nothing that touches hardware happens at import time any
# more (see _bootstrap for why).
WIFI_NAME = _DEFAULT_ROLE_NAMES["wifi"]
ETH_NAME  = _DEFAULT_ROLE_NAMES["eth"]
USB_NAME  = _DEFAULT_ROLE_NAMES["usb"]


def _role_name(key: str) -> str:
    """The CURRENT adapter name for a role key ('wifi' / 'eth' / 'usb').

    Always read at the moment of use.  The hot-plug thread rebinds the three
    names when hardware arrives or leaves, so anything that captured a name
    earlier — a button, a routing target — can be holding a name that no
    longer belongs to any role.
    """
    return {"wifi": WIFI_NAME, "eth": ETH_NAME, "usb": USB_NAME}.get(key, "")


def _key_for_name(name: str) -> str | None:
    """The role key for an adapter name, or None if no role has that name."""
    for key in ("wifi", "eth", "usb"):
        if _role_name(key) == name:
            return key
    return None


# ── The three slots, in order ──────────────────────────────────────────
# Slot 1  "Wi-Fi"    the main wireless card (built-in if there is one)
# Slot 2  "Wi-Fi 2"  a second wireless card — a USB dongle, say
# Slot 3  "Tether" / "Cable"  anything on a wire: a phone over USB or USB-C,
#                    a USB or USB-C Ethernet adapter or dock, a built-in port
#
# This one tuple is the order of the tiles on the strip AND the order AUTO
# prefers them in.  The phone comes last on purpose: it is usually metered
# mobile data and a battery, so it is the line kept in reserve.  To prefer the
# wire over the second Wi-Fi, swap "usb" and "eth" here — nothing else changes.
#
# The internal keys keep their historical names ("usb" is slot 2, "eth" is
# slot 3) so existing sparenet_settings.json files keep working; what the user sees
# comes from _slot_label, which describes the hardware actually in the slot.
ROLE_PRIORITY: tuple[str, str, str] = ("wifi", "usb", "eth")


def _slot_kind(key: str) -> str:
    """'wifi', 'tether' or 'cable' — what is physically in this slot now."""
    a = _RUNTIME_ROLES.get(key)
    if a:
        if a.get("wifi"):
            return "wifi"
        if _tether_kind(str(a.get("desc") or "")):
            return "tether"
        return "cable"
    return "cable" if key == "eth" else "wifi"


def _slot_label(key: str) -> str:
    """The word on the tile: Wi-Fi, Wi-Fi 2, Tether or Cable.

    Taken from the hardware, never from a brand.  Slot 2 is "Wi-Fi 2" when it
    holds a second wireless card; on a machine with no second wireless card it
    can hold a spare wired adapter instead, and then it says so ("Cable 2")
    rather than pretending to be Wi-Fi.
    """
    kind = _slot_kind(key)
    word = {"wifi": "Wi-Fi", "tether": "Tether", "cable": "Cable"}[kind]
    if key != "usb":
        return word
    if kind == "wifi":
        return "Wi-Fi 2"              # slot 1 is always the first Wi-Fi
    # A wired adapter in slot 2 is only "2" if slot 3 holds the same kind;
    # "Cable 2" beside a "Tether" reads like a missing first cable.
    third = _slot_kind("eth") if "eth" in _RUNTIME_ROLES else None
    return word + " 2" if third == kind else word

# ── The user's primary connection ──────────────────────────────────────
# ROLE_PRIORITY is the order of the tiles and the DEFAULT order AUTO prefers
# them in.  The settings panel lets the user name one of the three as primary;
# AUTO then prefers that one, fails over to the others in their usual order,
# and returns to it once it has proved itself again.  Saved in the config.
# Nothing about it outlives the program: on exit the routing goes back to
# whatever Windows decides.
_primary_role: list = [None]


def _auto_order() -> tuple:
    """Role keys in the order AUTO prefers them right now."""
    p = _primary_role[0]
    if p in ROLE_PRIORITY:
        return (p,) + tuple(k for k in ROLE_PRIORITY if k != p)
    return ROLE_PRIORITY


def set_primary(role, persist: bool = True) -> None:
    role = role if role in ROLE_PRIORITY else None
    if role == _primary_role[0] and persist:
        return
    _primary_role[0] = role
    log.info("Primary connection: %s",
             _slot_label(role) if role else "default order (Wi-Fi first)")
    if persist:
        try:
            _cfg_update(lambda c: c.__setitem__("primary_role", role))
        except Exception as ex:
            log.debug("Could not persist primary: %s", ex)


POLL_IV    = 0.25
OVERHEAD   = 1.0     # was 0.95, which made every reading 5% low against a speed test

# ── Throughput sampling ────────────────────────────────────────────────
# Three separate problems, and a flat eight-sample mean solved none of them
# well.
#
#  1. LAZY COUNTERS.  Plenty of NDIS miniports — RNDIS phone tethers above
#     all — refresh their octet counters on an internal timer of half a second
#     or more.  Polled every 250ms that yields 0, 0, 0, then one delta
#     carrying a whole second of traffic which, divided by 250ms, reads four
#     times too high.  Averaging keeps the long-run mean roughly honest and
#     hides the fact that every individual sample is wrong.  The fix is to
#     divide by the time since the counter last MOVED rather than since the
#     last poll: a zero delta means the counter was not refreshed, which is
#     not the same statement as "no traffic flowed".
#
#  2. LAG.  Eight samples at 250ms is a two-second boxcar.  It needs the full
#     two seconds to climb to a new steady value and another two to come off
#     it — so a speed test reads low for its first two seconds and carries on
#     reading high for two seconds after it has stopped.  That is the whole of
#     the "it lags, then converges, but there is still a gap" effect.
#
#  3. NOISE.  Which is why the averaging was there, and is still real.
#
# The resolution is a short window that COLLAPSES on a step change.  In steady
# traffic it averages and stays calm; the moment a sample departs from the
# running mean by more than STEP_RATIO it discards the history and restarts at
# the new level, so a transfer starting or stopping shows up within a poll or
# two instead of eight.  Steady-state smoothing is kept, lag on transitions is
# not.
SPEED_WINDOW = 4      # samples averaged once the rate is steady (~1s)
STEP_RATIO   = 2.5    # a sample this far off the mean is a step, not noise
STEP_FLOOR   = 2.0    # ...but only above this, or the ratio is noise on noise
STALL_MAX    = 2.5    # hard ceiling on how long a still counter may be excused
# Below this the tile shows a word instead of a rate.  It used to be 1 Mbps,
# which hid a whole audio call (about 0.1 Mbps) and most of a video call: the
# meter sat still while the call ran.  Now anything above idle chatter shows.
NOISE_GATE = 0.05
GHOST_TRAFFIC_MBPS = 1.0   # real traffic that overrules the ghost check

PING_WINDOW  = 20
STABLE_MIN   = 12
CHOKING_MAX  = 8
HOLDDOWN_SECS = 10.0          # first qualification only (see below)

# ── Re-qualification probation ─────────────────────────────────────────
# Leaving a link is fast; coming back to one that has already let you down is
# deliberately slow.  A link that has failed at any point in this session must
# hold at least REQUAL_MIN_SUCCESS_PCT of its probes across a continuous
# REQUAL_PROBATION_SECS before it is allowed to carry traffic again.  A flapping
# router therefore never reclaims the route: every failure restarts the clock.
REQUAL_PROBATION_SECS  = 180.0   # three minutes
REQUAL_MIN_SUCCESS_PCT = 85.0    # of every probe taken during those minutes
REQUAL_MIN_SAMPLES     = 120     # floor, so a stalled radar cannot pass on a
                                 # handful of lucky samples
# A repeat offender waits longer each time: 3, 6, 12, then 15 minutes.  With a
# flat three minutes a router that died every five reclaimed the route — and
# cut every connection doing it — for as long as the session lasted.  One
# failure is forgiven for each REQUAL_FORGIVE_SECS a link then stays stable.
REQUAL_BACKOFF_MAX_SECS = 900.0
REQUAL_FORGIVE_SECS     = 1800.0


def _probation_secs(fail_count: int) -> float:
    return min(REQUAL_PROBATION_SECS * 2 ** max(0, min(int(fail_count), 6) - 1),
               REQUAL_BACKOFF_MAX_SECS)

# Network names are re-read every second radar pass (~1-2s).  Cheap now: the
# Wi-Fi name comes from the driver or from the long-lived watcher, and wired
# names are cached; nothing is launched per scan.
SSID_TICKS    = 2
LATENCY_FENCE = 1.5

# ── Fast-failover tuning ───────────────────────────────────────────────
# Hold-down gates PROMOTION only.  Applying it in both directions would make
# escaping a link that just died as slow as trusting one that just recovered,
# which is backwards — hold-down exists to stop flapping when things improve.
# Escape is handled by a dedicated sentinel watching only the active link.
FAST_PROBE_IV      = 0.35   # sentinel probe interval
FAST_PROBE_TIMEOUT = 0.60   # per-probe socket timeout
FAST_FAIL_STRIKES  = 3      # consecutive misses before we bail out (~1.5s)
# A link the user picked by hand gets more rope than one AUTO picked for them.
# Three strikes is about a second and a half, which on a mobile line is an
# ordinary hiccup — and bailing out on it meant a deliberate click was quietly
# undone, AUTO switched itself back on, and the route wandered off to somewhere
# else twenty seconds later.  From the outside that is indistinguishable from
# the click never having worked.  A link that is physically gone still escapes
# immediately; this patience only applies while the adapter is up and has an IP.
MANUAL_FAIL_STRIKES = 9     # ≈ 4s of continuous failure before we override a human
SWITCH_SETTLE      = 2.0    # ignore probe failures right after a switch
MANUAL_GRACE       = 6.0    # how long a manual pick may sit routeless before
                            # we hand control back to AUTO (failsafe wins)
# A forced switch is enforced for this long regardless of stability, which is
# comfortably more than the radar needs (20 samples) to form its own opinion.
FORCE_ENFORCE_SECS = 25.0

# ── Hijack handling ────────────────────────────────────────────────────
# Owning a default route is not misbehaviour — every link is meant to keep one.
# The only question is who Windows *prefers*.  We answer that with metrics, and
# escalate to blocking only if metrics demonstrably fail.
HIJACK_ESCALATE_AFTER = 8      # guard passes (~2s) before we reach for a block
GUARD_BLOCK_SECS      = 10.0   # minimum life of a block, stops block/release flap

# ── Call-quality gate ──────────────────────────────────────────────────
# Reference points for interactive video (Teams / Zoom guidance): round trip
# under ~100ms is comfortable, 150ms is the edge of noticeable, beyond ~200ms
# people start talking over each other.  Jitter matters more than raw latency
# for audio, and packet loss above ~5% is audible.
# ── Self-inflicted congestion ──────────────────────────────────────────
# A link carrying a large transfer measures worse than the same link idle, and
# not because anything is wrong with it.  The transfer fills the queue at the
# bottleneck and every other packet — our probes included — waits behind it.
# That is bufferbloat, it is normal, and on a domestic line it can add hundreds
# of milliseconds for exactly as long as the transfer runs.
#
# Unhandled it produces the nastiest failure this HUD is capable of: start a
# speed test, watch the link it is running on get flagged as degraded BECAUSE
# it is busy, and watch AUTO move the route out from under the transfer.  The
# measurement causes the fault it then reports, and the user sees a failover
# they had no reason to expect.
#
# So a loaded link is allowed more latency and more jitter.  It is NOT allowed
# more loss: a link dropping packets under load is in real trouble, and under
# load is precisely when that should be believed.
BUSY_MBPS       = 8.0   # at or above this, a link is carrying a real transfer
BUSY_RTT_FACTOR = 2.2   # the extra latency and jitter that earns it
BUSY_LINGER_SECS = 20.0 # ...and for how long after the transfer stops
_busy_until: dict[str, float] = {}

CALL_LATENCY_MS     = 150.0  # sustained median RTT that counts as degraded
CALL_JITTER_MS      = 40.0   # sustained jitter that counts as degraded
CALL_LOSS_PCT       = 20.0   # probe loss over the rolling window
QUALITY_MIN_SAMPLES = 8      # never judge a link on fewer samples than this
QUALITY_DEGRADE_SECS = 5.0   # must stay bad this long before we act
AUTO_SWITCH_DWELL   = 25.0   # minimum time on a link before AUTO may promote
                             # away from it.  Failures bypass this entirely —
                             # the sentinel escapes in under two seconds.
# Anti-flap for the quality gate (same for every profile).  Entering "poor" is
# as quick as before; LEAVING it needs the link clearly better — every figure
# under 85% of its limit — for QUALITY_RECOVER_SECS, and AUTO will not move the
# route back to a line that recovered less than QUALITY_RETURN_SECS ago while
# the line it is on is healthy.
QUALITY_EXIT_FACTOR  = 0.85
QUALITY_RECOVER_SECS = 10.0
QUALITY_RETURN_SECS  = 180.0
QUALITY_MARGIN_MS   = 30.0   # an alternative must be meaningfully better,
                             # otherwise we would trade one mediocre link
                             # for another and interrupt the call for nothing

TCP_TARGETS = [("8.8.8.8", 443), ("1.1.1.1", 443)]
# Three different operators (Google, Cloudflare, Quad9), so one provider being
# blocked or having a bad minute cannot make a healthy link look dead.
UDP_TARGETS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]

_CPT_HOST       = "www.msftconnecttest.com"
_CPT_PATH       = "/connecttest.txt"
_CPT_EXPECTED   = "Microsoft Connect Test"
_CPT_TIMEOUT    = 1.5

UI_HEIGHT     = 48      # grown from 42.  The binding constraint is the control
                        # column, not the tiles: minimise and close split the
                        # body height exactly in half, so the window height less
                        # both grab borders and the frame is what each of those
                        # two buttons gets.  At 42 that was ~15px a button —
                        # under the ~16px where a glyph stays legible and a
                        # target stays comfortable.  48 puts them at ~19px.

# ── Chrome / presentation ───────────────────────────────────────
# A grab border wide enough to actually hit with a mouse.  The tiles used to
# reach within a pixel or two of the window edge, leaving nowhere to pick the
# HUD up without clicking a button and switching a route by accident.
GRIP_PX          = 5     # thickness of the draggable frame on every side
HUD_ALPHA_IDLE   = 0.70  # see-through while ignored
HUD_ALPHA_HOVER  = 0.97  # near-solid the moment the pointer is over it
ALPHA_FADE_STEP  = 0.045 # per 15 ms — a fade, not a flicker

# Width the tiles are allowed to reclaim once labels get shorter again.  The
# delay is what stops a countdown ticking from 10:00 to 9:59 shoving the whole
# HUD sideways twice a second.
#
# Short, because a tile is now the ONLY place its information lives: with the
# icons and the ownership dot gone the label is the whole tile, so a width that
# lingers seconds after the text stopped needing it just reads as a gap.  1.2s
# is above the frame rate of a speed reading flipping between 9.9 and 10.1
# Mbps, which is the one oscillation that would otherwise be visible.
TILE_SHRINK_HOLD = 1.2   # seconds a narrower width must hold before it applies

# How long the profile panel tolerates the pointer being off it before it
# dismisses itself.  Long enough to cross the gap from the gear to the panel
# without it vanishing under the hand; short enough that it never feels like
# something left open by accident.
MENU_LINGER_SECS = 1.4

# The profile button is a full-height column on the far left, mirroring the
# minimise/close column on the far right.  Wider than that pair because it is a
# single target rather than two stacked ones, and because it is the only
# control on the HUD whose meaning is carried entirely by a drawn glyph — a
# glyph too small to read is a button nobody presses.
GEAR_W  = 34    # column width, matched against CTL_W = 28 on the other side
GEAR_PX = 21    # drawn gear diameter, up from the 15px tile icons

# ── Tile sizing ─────────────────────────────────────────────────
# Each tile is measured and sized on its own now, in pixels rather than in
# character cells, because the tiles carry network names of wildly different
# lengths and forcing all three to the width of the longest wastes most of the
# HUD on padding.
# The floor is a mouse-target floor, not a layout one: below roughly this a
# tile stops being comfortable to hit even though its text would still fit.
# The ceiling exists only so that a pathological adapter name cannot push the
# HUD off the side of the screen — it is set well above anything the tiles
# actually produce, so in normal running nothing is ever elided and the width
# is decided purely by what there is to say.
TILE_MIN_PX  = 84        # never narrower than this, or a tile stops being a target
TILE_MAX_PX  = 460       # hard safety ceiling; real labels never come near it
TILE_PAD_PX  = 16        # breathing room inside a tile, left and right combined

# Width of the minimise / close column.  Wider than it was: the two buttons
# split it exactly in half now and both have to be comfortable mouse targets.
CTL_W = 28

# ── Health, and when to actually alarm ──────────────────────────
# The old UI painted a tile red whenever the link was not "stable", where
# stable meant "has served a three-minute qualification".  A working link that
# had merely been re-armed therefore read "No internet" in red while the user
# was browsing over it.  Red is now reserved for links that genuinely have no
# path out; everything else is amber or quiet.
OFFLINE_LOSS_PCT   = 90.0  # at or above this the link really has no way out
OFFLINE_MIN_PROBES = 6     # ...but only once that many probes have actually run
BADGE_SUSTAIN_SECS = 6.0   # a link must stay poor this long before the tile says so
BADGE_CLEAR_SECS   = 3.0   # ...and stay good this long before the badge goes away

# ═══════════════════════════════════════════════════════════════
#  USE PROFILES  —  what this connection is actually FOR
#
#  Every threshold above is a compromise struck for "general use", and a
#  compromise is the wrong answer for someone who knows what they are doing
#  with the link.  150ms of round trip is unremarkable in a browser, survivable
#  on a Teams call and unplayable in a shooter.  A 25-second dwell is prudence
#  while you read email and a dead broadcast while you are live on Twitch.
#
#  A profile changes two things, and only two:
#
#    · WHEN A TILE COMPLAINS — the latency / jitter / loss a link has to cross
#      before the HUD is willing to call it degraded.
#    · HOW EAGER AUTO IS TO MOVE — switching the route re-runs source selection
#      and drops every connection that was in flight.  That is a shrug
#      mid-browse, a two-second reconnect mid-call, and a severed stream
#      mid-broadcast.  So the profiles with the most to lose from a switch are
#      deliberately the stickiest ones.
#
#  It changes NOTHING about how a dead link is detected or escaped.  The
#  sentinel's strike counts, the offline thresholds, the re-qualification
#  probation and the manual-lock grace period are identical in all four
#  profiles, because "this link has no path out" is not a matter of taste.  A
#  profile can make the HUD fussier or calmer about a link that works; it
#  cannot make it slower to rescue you from one that doesn't.
#
#  GENERAL at BALANCED sensitivity reproduces the constants above exactly, and
#  _selftest_profiles() asserts it on every start.  That is the guarantee that
#  shipping this menu is not a behaviour change for anyone who never opens it.
# ═══════════════════════════════════════════════════════════════

# Hard rails.  The tables below are hand-written and a typo in one of them is
# a HUD that strobes, or an AUTO that looks like it has stopped working.  Every
# value is clamped into a band that stays
# legible, so no combination of the two menus can produce a broken HUD.
_TUNE_LIMITS: dict[str, tuple[float, float]] = {
    "call_latency_ms":      (40.0, 400.0),
    "call_jitter_ms":       (8.0,  150.0),
    "call_loss_pct":        (5.0,   60.0),
    "quality_margin_ms":    (10.0, 200.0),
    "quality_degrade_secs": (3.0,   30.0),
    "auto_switch_dwell":    (10.0, 400.0),
    "badge_sustain_secs":   (2.0,   20.0),
    "badge_clear_secs":     (2.0,   20.0),
}

# A note on the loss figures, because they look far too lenient next to the
# vendor guidance and are not.  Microsoft wants packet loss under 1% for a
# good call; the radar measures loss over a rolling PING_WINDOW of 20 probes,
# so its resolution is 5 percentage points and a single missed probe already
# reads as "5% loss".  A 1% limit would therefore fire on every probe that was
# merely unlucky.  10% is two misses out of twenty — the smallest step this
# instrument can express that actually means something.  The vendor numbers
# are the right target for the LINK; they are not a threshold you can hand to
# a twenty-sample estimator without translating first.
#
# Same caveat on latency.  The radar's RTT is measured to 8.8.8.8 and 1.1.1.1,
# not to the nearest Teams or Riot edge, so it carries public-internet path
# that the application itself never sees.  Every latency limit below is set
# above the vendor's figure by roughly that difference, on purpose.

PROFILE_ORDER = ("general", "calls", "gaming", "stream")

PROFILES: dict[str, dict] = {
    # ── The original tuning, unchanged and still the default ──────────
    "general": {
        "label": "General",
        "blurb": "Browsing, mail, streaming video. The original tuning.",
        "needs": "Everyday use  ·  5.0 ↓ / 1.0 ↑ Mbps",
        "call_latency_ms":      150.0,
        "call_jitter_ms":        40.0,
        "call_loss_pct":         20.0,
        "quality_margin_ms":     30.0,
        "quality_degrade_secs":   5.0,
        "auto_switch_dwell":     25.0,
        "badge_sustain_secs":     6.0,
        "badge_clear_secs":       3.0,
    },

    # ── Teams / Zoom / Meet ───────────────────────────────────────────
    # Microsoft's own network guidance: keep round trip under 100ms, treat
    # 150ms as the edge of noticeable, keep jitter under 30ms, keep loss as
    # near zero as the link allows.  Zoom's published figure for 1080p group
    # video is 3.8 Mbps up and 3.0 Mbps down; 720p wants 2.6 up / 1.8 down,
    # and Teams will hold HD under 1.5 Mbps when it has to.  Bandwidth is
    # rarely what breaks a call — jitter is — which is why the jitter limit is
    # the one that moves most here.
    #
    # Moderately sticky rather than very.  Teams and Zoom both survive a route
    # change: the media stream re-negotiates in about two seconds and the
    # meeting stays up.  Annoying mid-sentence, not fatal — so this profile is
    # still allowed to rescue a call from a link that has gone bad, which is
    # the whole reason someone would pick it.
    "calls": {
        "label": "Video calls & remote work",
        "blurb": "Teams, Zoom, Meet, VPN. Guards jitter hardest.",
        "needs": "1080p group call  ·  3.0 ↓ / 3.8 ↑ Mbps",
        "call_latency_ms":      120.0,
        "call_jitter_ms":        30.0,
        "call_loss_pct":         10.0,
        "quality_margin_ms":     40.0,
        "quality_degrade_secs":   6.0,
        "auto_switch_dwell":     45.0,
        "badge_sustain_secs":     5.0,
        "badge_clear_secs":       3.0,
    },

    # ── Online gaming ─────────────────────────────────────────────────
    # The genre question answers itself once you sort games by what they
    # actually demand of a link.  Competitive shooters and fighters — CS2,
    # Valorant, Apex, Rocket League, Street Fighter — are the strictest, and
    # they are strict about exactly one thing: consistency.  Guidance across
    # the board is under 30ms ping for competitive play, under 15ms for
    # pro-level, jitter under 5-15ms, loss at zero.  MOBAs and shooters like
    # League, Dota and Fortnite tolerate a little more; MMOs and turn-based
    # games barely care.  Tuning for the strictest case covers all of them,
    # and costs the MMO player nothing but a slightly keener tile.
    #
    # Bandwidth is a non-issue and worth saying plainly: almost every one of
    # those titles runs under 1 Mbps in each direction.  Nobody has ever lost
    # a match to a bandwidth shortage on a link that could hold a video call.
    # Jitter is the whole game, so it gets the tightest limit in the file.
    #
    # Very sticky.  A route switch does not degrade a game session, it ENDS
    # it — you are disconnected from the server and the match goes on without
    # you.  So this profile mostly changes what the HUD TELLS you: the badge
    # arrives fast (3s) so you can see lag coming and call it, while AUTO is
    # held back hard so it cannot drop you out of a match to chase 20ms.
    "gaming": {
        "label": "Online gaming",
        "blurb": "Shooters, MOBAs, fighters. Jitter is the enemy.",
        "needs": "Competitive play  ·  1.0 ↓ / 1.0 ↑ Mbps",
        "call_latency_ms":       80.0,
        "call_jitter_ms":        15.0,
        "call_loss_pct":         10.0,
        "quality_margin_ms":     60.0,
        "quality_degrade_secs":   4.0,
        "auto_switch_dwell":     90.0,
        "badge_sustain_secs":     3.0,
        "badge_clear_secs":       3.0,
    },

    # ── Streaming & vlogging ──────────────────────────────────────────
    # Twitch's own guideline for 1080p60 is 6000 kbps CBR; YouTube publishes
    # 4.5-9 Mbps for the same.  The universal advice is to keep the encoder at
    # 60-75% of your stable upload, i.e. leave 1.5x headroom, which puts a
    # comfortable 1080p60 stream at roughly 9-15 Mbps up.  This is the only
    # profile where UPLOAD is the binding constraint rather than latency, and
    # the tile already reports upload live — the arrow flips to ↑ the moment
    # the encoder is the busiest thing on the link.
    #
    # The limits are deliberately lopsided.  Latency and jitter are generous,
    # because RTMP is buffered and a broadcast does not care about a hundred
    # milliseconds.  Loss is the strict one, because loss is what collapses an
    # RTMP bitrate and puts "stream health: poor" on the dashboard.
    #
    # The stickiest profile by a distance.  A route change mid-broadcast drops
    # the RTMP connection: the stream goes offline, the VOD splits in two, and
    # the chat watches it happen.  There is almost no link-quality improvement
    # worth that, so AUTO is held for two and a half minutes and needs a
    # dramatically better alternative before it will move at all.
    "stream": {
        "label": "Streaming & vlogging",
        "blurb": "Twitch, YouTube, Discord. Encoder needs 2× headroom.",
        "needs": "1080p60 at 6 Mbps  ·  3.0 ↓ / 12.0 ↑ Mbps",
        "call_latency_ms":      220.0,
        "call_jitter_ms":        60.0,
        "call_loss_pct":         10.0,
        "quality_margin_ms":     90.0,
        "quality_degrade_secs":   8.0,
        "auto_switch_dwell":    150.0,
        "badge_sustain_secs":     4.0,
        "badge_clear_secs":       4.0,
    },
}

# ── One dial, not two ──────────────────────────────────────────────────
# An earlier cut of this had a second "how keen should I be" dial that scaled
# every threshold by a multiplier.  It is gone, and deliberately.  Asking
# someone to pick a use case AND a keenness is asking them to do the tuning
# themselves in two moves, when the use case already implies the answer: a
# competitive shooter does not want a "relaxed" jitter limit, and a live
# broadcast does not want a "sharp" one that yanks the route mid-stream.  The
# numbers below are the ones the benchmarks actually call for, per use case,
# and there is nothing left for a second dial to usefully say.
_profile_name = "general"


def _compute_tune(profile: str) -> dict:
    """One profile's numbers, clamped into the safe band."""
    p = PROFILES.get(profile) or PROFILES["general"]
    return {key: min(max(float(p[key]), lo), hi)
            for key, (lo, hi) in _TUNE_LIMITS.items()}


# The live numbers.  Read directly, without a lock, by the radar, the sentinel
# and the paint loop.
_TUNE: dict = _compute_tune("general")


def set_profile(profile: str | None = None, persist: bool = True) -> None:
    """Swap the live tuning.  Called from the UI thread.

    _TUNE is REBOUND rather than mutated.  Worker threads read it without
    taking a lock — deliberately, since it is read several times a second on
    three links and the contention would be pure cost — and rebinding a module
    name is atomic under the GIL, so a reader gets either the whole old dict
    or the whole new one.  Updating keys in place would instead leave a window,
    microseconds wide but real, in which a reader could pair a gaming jitter
    limit with a streaming dwell and act on a tuning that no profile actually
    describes.  That is the class of bug that surfaces once a month and cannot
    be reproduced on demand, so it is designed out rather than tested for.
    """
    global _profile_name, _TUNE
    if profile is not None and profile in PROFILES:
        _profile_name = profile
    _TUNE = _compute_tune(_profile_name)
    log.info("Profile: %s — latency>%.0fms jitter>%.0fms loss>%.0f%% "
             "dwell %.0fs badge %.1fs", _profile_name,
             _TUNE["call_latency_ms"], _TUNE["call_jitter_ms"],
             _TUNE["call_loss_pct"], _TUNE["auto_switch_dwell"],
             _TUNE["badge_sustain_secs"])
    if persist:
        try:
            name = _profile_name
            _cfg_update(lambda c: c.__setitem__("profile", name))
        except Exception as ex:
            log.debug("Could not persist profile: %s", ex)


def _selftest_profiles() -> bool:
    """General must equal the constants above, to the digit.

    This is the load-bearing promise of the whole feature and it is one
    dictionary edit away from quietly becoming false, so it is checked at
    runtime rather than trusted.  A mismatch is logged loudly and changes
    nothing else: a wrong default is a bad day, and refusing to start over it
    would be a worse one.
    """
    baseline = {
        "call_latency_ms":      CALL_LATENCY_MS,
        "call_jitter_ms":       CALL_JITTER_MS,
        "call_loss_pct":        CALL_LOSS_PCT,
        "quality_margin_ms":    QUALITY_MARGIN_MS,
        "quality_degrade_secs": QUALITY_DEGRADE_SECS,
        "auto_switch_dwell":    AUTO_SWITCH_DWELL,
        "badge_sustain_secs":   BADGE_SUSTAIN_SECS,
        "badge_clear_secs":     BADGE_CLEAR_SECS,
    }
    got  = _compute_tune("general")
    bad  = {k: (v, got[k]) for k, v in baseline.items() if got[k] != v}
    if bad:
        log.error("Profile self-test FAILED — General has drifted from the "
                  "module defaults: %s", bad)
        return False
    # And every other profile has to survive the clamps as something a human
    # would recognise, or the menu can hand the radar nonsense.
    for pname in PROFILE_ORDER:
        t = _compute_tune(pname)
        if not (t["badge_clear_secs"] <= t["auto_switch_dwell"]
                and t["quality_degrade_secs"] <= t["auto_switch_dwell"]):
            log.error("Profile self-test: %s has a dwell shorter than its own "
                      "hysteresis", pname)
            return False
    return True


def _restore_saved_profile() -> None:
    """Restore whatever the user last chose (called from _bootstrap).

    persist=False because writing the config back on every start is pointless
    churn, and because a failed read should not overwrite a file that might
    simply have been locked.  .get("sensitivity") is deliberately not read: a
    config written by the two-dial build is still a valid config, the stale key
    is simply ignored and drops out the next time the profile is saved.
    """
    _selftest_profiles()
    try:
        saved = _load_cfg().get("profile")
        set_profile(saved if isinstance(saved, str) else None, persist=False)
    except Exception:
        set_profile(persist=False)


# How long a manual click will wait for an in-flight route apply to finish
# before giving up.  Long enough to outlast a normal switch, short enough that
# a wedged apply cannot make the HUD feel stuck.
MANUAL_APPLY_WAIT  = 3.0

# Kind icons are drawn on a Canvas rather than typed as glyphs.  Symbol fonts
# are the obvious route and the wrong one here: Segoe MDL2 Assets ships on 10,
# Segoe Fluent Icons on 11, the code points do not fully overlap, and a glyph
# the installed font lacks renders as a tofu box that is indistinguishable
# from a bug.  Twenty lines of arcs and rectangles always render, always match
# the palette, and can be tinted to carry the link's health as well as its kind.
ICON_PX = 15             # square side of the drawn kind icon

_WIFI_IFTYPES = {71}

def _is_wifi_adapter(name: str) -> bool:
    try:
        buf  = _get_adapters_buf()
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            if addr.contents.FriendlyName == name:
                return addr.contents.IfType in _WIFI_IFTYPES
            addr = addr.contents.Next
    except Exception:
        pass
    return False


# Whether the spare slot is a wireless dongle (and so worth auto-reconnecting).
# Recomputed by _bootstrap and on every hot-plug rediscovery — a dongle that was
# unplugged at launch used to leave this False for the whole session.
USB_IS_WIFI = False


def _usb_role_is_wifi() -> bool:
    rec = _RUNTIME_ROLES.get("usb") or {}
    return bool(rec.get("wifi")) or _is_wifi_adapter(USB_NAME)

# ═══════════════════════════════════════════════════════════════
#  GLOBAL STATE (unchanged)
# ═══════════════════════════════════════════════════════════════
state_lock = threading.RLock()
stop_event = threading.Event()

state: dict = {
    "auto_mode":      True,
    "active_target":  WIFI_NAME,
    "route_applying": False,
    "anchor_x": None,
    "anchor_y": None,

    "wifi_op": 0, "eth_op": 0, "usb_op": 0,

    "wifi_history": deque(maxlen=PING_WINDOW),
    "eth_history":  deque(maxlen=PING_WINDOW),
    "usb_history":  deque(maxlen=PING_WINDOW),
    "wifi_stable": False, "eth_stable": False, "usb_stable": False,

    "wifi_holddown_start": None,
    "eth_holddown_start":  None,
    "usb_holddown_start":  None,

    # Timestamped probe log per link, used to measure the success rate
    # across a probation window that is far longer than the 20-sample radar view.
    "wifi_probe_log": deque(), "eth_probe_log": deque(), "usb_probe_log": deque(),
    "wifi_ever_failed": False, "eth_ever_failed": False, "usb_ever_failed": False,
    "wifi_fail_count": 0, "eth_fail_count": 0, "usb_fail_count": 0,
    "wifi_requal_pct": 0.0, "eth_requal_pct": 0.0, "usb_requal_pct": 0.0,
    "wifi_requal_left": 0.0, "eth_requal_left": 0.0, "usb_requal_left": 0.0,

    "wifi_luid": 0, "eth_luid": 0, "usb_luid": 0,
    "wifi_idx":  0, "eth_idx":  0, "usb_idx":  0,

    "wifi_dl": 0.0, "wifi_ul": 0.0, "wifi_gb": 0.0,
    "eth_dl":  0.0, "eth_ul":  0.0, "eth_gb":  0.0,
    "usb_dl":  0.0, "usb_ul":  0.0, "usb_gb":  0.0,

    "wifi_gb_base": None, "eth_gb_base": None, "usb_gb_base": None,

    "wifi_ssid": "", "eth_ssid": "", "usb_ssid": "",
    "wifi_band": "", "eth_band": "", "usb_band": "",
    "wifi_last_ssid": "", "usb_last_ssid": "",

    # Routing intent and observed reality
    "wifi_ip": None, "eth_ip": None, "usb_ip": None,
    "manual_lock":     False,   # a human picked this link; guard must not undo it
    "manual_since":    0.0,
    "force_until":     0.0,     # guard enforces the target until this monotonic ts

    # Call quality
    "wifi_rtt": 0.0, "eth_rtt": 0.0, "usb_rtt": 0.0,
    "wifi_jit": 0.0, "eth_jit": 0.0, "usb_jit": 0.0,
    "wifi_loss": 0.0, "eth_loss": 0.0, "usb_loss": 0.0,
    "wifi_hist_n": 0, "eth_hist_n": 0, "usb_hist_n": 0,
    "wifi_degraded_since": None, "eth_degraded_since": None, "usb_degraded_since": None,
    "wifi_clean_since": None, "eth_clean_since": None, "usb_clean_since": None,
    "wifi_recovered_at": None, "eth_recovered_at": None, "usb_recovered_at": None,
    "last_switch_ts":  0.0,
    "route_owner_idx": 0,       # ifindex Windows is ACTUALLY routing through
    "_dwell_logged":   False,
    "_return_logged":  False,

    # Completed radar passes.  Until the first one, every link reads op=0 —
    # not because anything is down but because nothing has been measured — and
    # the sentinel must not act on that.  It did: at launch it declared the
    # active Wi-Fi "down", escaped from it, and sentenced a perfectly healthy
    # link to the three-minute re-qualification.
    "radar_passes":    0,
    # Until this monotonic time, links that drop are not held against their
    # record.  Set after resume from sleep, when every adapter reconnects at
    # its own pace and none of them has actually let anyone down.
    "resume_grace_until": 0.0,
}

_thread_registry: dict[str, threading.Thread] = {}


def _reset_link_state(key: str, forget_failures: bool) -> None:
    """Forget what has been measured about one link.  Caller holds state_lock.

    Used when the evidence no longer describes the link: after sleep, and when
    a role is handed to a different physical adapter.  `forget_failures` also
    clears the record that sends a link to the long re-qualification — right
    after sleep (sleep is not the link's fault) and for a different adapter
    (whose record it never was), wrong for anything else.
    """
    state[f"{key}_history"].clear()
    state[f"{key}_probe_log"].clear()
    state[f"{key}_stable"] = False
    state[f"{key}_holddown_start"] = None
    state[f"{key}_requal_pct"]  = 0.0
    state[f"{key}_requal_left"] = 0.0
    state[f"{key}_degraded_since"] = None
    state[f"{key}_clean_since"] = None
    state[f"{key}_recovered_at"] = None
    state[f"{key}_hist_n"] = 0
    state[f"{key}_loss"] = 0.0
    if forget_failures:
        state[f"{key}_ever_failed"] = False
        state[f"{key}_fail_count"] = 0
    with _rtt_lock:
        _rtt_hist.pop(key, None)
        _rtt_host.pop(key, None)
        _pkt_hist.pop(key, None)
    _ghost.pop(key, None)
    _walled.pop(key, None)
    _last_full_probe.pop(key, None)


def _thread_excepthook(args) -> None:
    """Record why a worker died.  Without this the watchdog restarts a thread
    every few seconds and the reason never reaches the log."""
    if args.exc_type is SystemExit:
        return
    log.error("Unhandled exception in thread '%s': %s",
              getattr(args.thread, "name", "?"), args.exc_value,
              exc_info=(args.exc_type, args.exc_value, args.exc_traceback))


try:
    threading.excepthook = _thread_excepthook
except Exception:
    pass

# ═══════════════════════════════════════════════════════════════
#  THREAD WATCHDOG (unchanged)
# ═══════════════════════════════════════════════════════════════
_THREAD_FACTORIES: dict = {}

def _watchdog() -> None:
    while not stop_event.is_set():
        time.sleep(3)
        # On exit every worker returns at once; without this check the watchdog
        # restarts all of them mid-teardown.
        if stop_event.is_set():
            break
        for name, factory in _THREAD_FACTORIES.items():
            t = _thread_registry.get(name)
            if t is None or not t.is_alive():
                log.warning("Thread '%s' died — restarting.", name)
                nt = threading.Thread(target=factory, name=name, daemon=True)
                _thread_registry[name] = nt
                nt.start()

# ═══════════════════════════════════════════════════════════════
#  DEFAULT ROUTE DETECTION (unchanged)
# ═══════════════════════════════════════════════════════════════
def _default_route_table() -> list[tuple[int, int]]:
    """Every 0.0.0.0/0 route as (ifindex, metric).

    Uses the documented two-call pattern: size the buffer, allocate, then fill.
    Handing the API the address of a NULL pointer with size 0 returns
    ERROR_INSUFFICIENT_BUFFER every time, which reads to every caller as
    "nothing on this machine has a default route" — and that silently jams
    apply_route()'s readiness gate shut forever.
    """
    rows: list[tuple[int, int]] = []
    try:
        size = ctypes.c_ulong(0)
        ret = iphlpapi.GetIpForwardTable(None, ctypes.byref(size), 0)
        if ret != ERROR_INSUFFICIENT_BUFFER or size.value == 0:
            log.debug("GetIpForwardTable sizing returned %d (size=%d)", ret, size.value)
            return rows
        # The table can grow between sizing and filling — a DHCP lease landing,
        # a link coming up — and a failed fill reads to every caller as "no
        # default route anywhere", which shuts apply_route's readiness gate for
        # that pass.  Grow and retry, as the documentation prescribes.
        buf = None
        for _attempt in range(4):
            buf = ctypes.create_string_buffer(size.value + 1024)
            size.value = len(buf)
            ret = iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), 0)
            if ret != ERROR_INSUFFICIENT_BUFFER:
                break
        if ret != NO_ERROR:
            log.debug("GetIpForwardTable fill returned %d", ret)
            return rows
        table = ctypes.cast(buf, ctypes.POINTER(MIB_IPFORWARDTABLE)).contents
        n = int(table.dwNumEntries)
        if n <= 0:
            return rows
        entries = ctypes.cast(
            ctypes.addressof(table) + MIB_IPFORWARDTABLE.table.offset,
            ctypes.POINTER(MIB_IPFORWARDROW * n),
        ).contents
        for i in range(n):
            row = entries[i]
            if row.dwForwardDest == 0 and row.dwForwardMask == 0:
                rows.append((int(row.dwForwardIfIndex), int(row.dwForwardMetric1)))
    except Exception as ex:
        log.debug("_default_route_table error: %s", ex)
    return rows

def _iface_metric_map() -> dict[int, int]:
    """ifindex -> IPv4 interface metric, for every interface at once."""
    out: dict[int, int] = {}
    if not _IFTABLE_API:
        return out
    table_ptr = ctypes.POINTER(MIB_IPINTERFACE_TABLE)()
    try:
        if iphlpapi.GetIpInterfaceTable(AF_INET, ctypes.byref(table_ptr)) != NO_ERROR:
            return out
        if not table_ptr:
            return out
        count = int(table_ptr.contents.NumEntries)
        if count <= 0:
            return out
        rows = ctypes.cast(
            ctypes.byref(table_ptr.contents.Table),
            ctypes.POINTER(MIB_IPINTERFACE_ROW * count),
        ).contents
        for i in range(count):
            out[int(rows[i].InterfaceIndex)] = int(rows[i].Metric)
    except Exception as ex:
        log.debug("_iface_metric_map error: %s", ex)
    finally:
        try:
            if table_ptr:
                iphlpapi.FreeMibTable(table_ptr)
        except Exception:
            pass
    return out


def _best_interface_ex(dest_ip: str = "8.8.8.8") -> int:
    """The ifindex Windows would use right now to reach `dest_ip`, or 0."""
    if not _BESTIF_API:
        return 0
    try:
        sa = SOCKADDR_IN()
        sa.sin_family = AF_INET
        sa.sin_port   = 0
        packed = socket.inet_aton(dest_ip)
        for i in range(4):
            sa.sin_addr[i] = packed[i]
        idx = ctypes.c_ulong(0)
        ret = iphlpapi.GetBestInterfaceEx(ctypes.byref(sa), ctypes.byref(idx))
        if ret == NO_ERROR and idx.value:
            return int(idx.value)
        log.debug("GetBestInterfaceEx ret=%d idx=%d", ret, idx.value)
    except Exception as ex:
        log.debug("GetBestInterfaceEx error: %s", ex)
    return 0


def route_owner_ifindex(routes: list[tuple[int, int]] | None = None) -> int:
    """Which interface is Windows ACTUALLY sending internet traffic out of.

    This used to be `min(default routes, key=route metric)`, and that answer
    was wrong in the one situation where being wrong matters most.

    Windows does not rank default routes by the route's own metric.  It ranks
    them by the route metric PLUS the metric of the interface the route sits
    on.  Reading only the route half meant the HUD saw whatever it had just
    written into the route table and reported it back as fact — a perfectly
    self-confirming answer.  A phone tether arriving with a low interface
    metric could therefore carry every packet while the HUD lit up Wi-Fi as
    the active link, showed it as "Connected" with no throughput, and — worse
    — handed _check_for_leak the "the target does own the route" excuse that
    stops it from fixing anything.  The one guard against exactly this failure
    was disarmed by the misreading.

    So the kernel is asked directly first.  GetBestInterfaceEx runs the real
    route-selection algorithm, including every tie-break this code would
    otherwise have to reproduce.  The combined-metric sum is kept as a fallback
    for the case where that call is unavailable, and it is still a strictly
    better model than the route metric alone.
    """
    idx = _best_interface_ex()
    if idx:
        return idx
    if routes is None:
        routes = _default_route_table()
    if not routes:
        return 0
    if_metrics = _iface_metric_map()
    return min(routes, key=lambda r: (if_metrics.get(r[0], 0) + r[1], r[0]))[0]


def get_all_default_route_ifindexes() -> set[int]:
    return {idx for idx, _ in _default_route_table()}

def adapter_has_default_route(ifindex: int) -> bool:
    if not ifindex:
        return False
    return ifindex in get_all_default_route_ifindexes()

# ═══════════════════════════════════════════════════════════════
#  ROUTING ENGINE
# ═══════════════════════════════════════════════════════════════

# The single most important line in this file.
#
# GetIpInterfaceEntry hands back SitePrefixLength as 255 for IPv4.  Feeding that
# straight back into SetIpInterfaceEntry is rejected with ERROR_INVALID_PARAMETER
# (87).  From the Microsoft documentation for SetIpInterfaceEntry:
#
#   "However for IPv4, an application must not try to modify the
#    SitePrefixLength member of the MIB_IPINTERFACE_ROW structure.
#    For IPv4, the SitePrefixLength member must be set to 0."
#
# Omit this and EVERY SetIpInterfaceEntry call in the program fails with 87.
# The routing engine then looks busy in the log while changing nothing at all,
# which is a remarkably difficult symptom to read.
def _prepare_row_for_set(row: "MIB_IPINTERFACE_ROW") -> None:
    if row.Family == AF_INET:
        row.SitePrefixLength = 0

_if_metric_prev: dict[int, tuple[int, int]] = {}   # luid -> (automatic?, metric)


def _user_manual_metric(luid: int) -> int | None:
    """The hand-set interface metric this adapter had before we changed it, or
    None if it was automatic.  1 and 9000 are this program's own values — left
    behind by a session that died — and are never treated as the user's."""
    prev = _if_metric_prev.get(int(luid or 0))
    if prev and prev[0] == 0 and prev[1] not in (1, 9000):
        return prev[1]
    return None


def _set_interface_metric(luid: int, metric: int) -> bool:
    # Only ever called to TAKE the metric (apply_route, the guard); once
    # shutdown has begun the only legitimate writer is the restore.
    if not luid or stop_event.is_set():
        return False
    row = MIB_IPINTERFACE_ROW()
    row.Family        = AF_INET
    row.InterfaceLuid = luid
    ret = iphlpapi.GetIpInterfaceEntry(ctypes.byref(row))
    if ret != NO_ERROR:
        log.warning("GetIpInterfaceEntry luid=%d ret=%d", luid, ret)
        return False
    if row.UseAutomaticMetric == 0 and row.Metric == metric:
        return True                      # already correct - don't touch the stack
    # What the user had before we touched it, so exit can put back a metric
    # they set by hand instead of flattening it to "automatic".
    _if_metric_prev.setdefault(int(luid), (int(row.UseAutomaticMetric), int(row.Metric)))
    row.UseAutomaticMetric = 0
    row.Metric             = metric
    _prepare_row_for_set(row)
    ret = iphlpapi.SetIpInterfaceEntry(ctypes.byref(row))
    if ret != NO_ERROR:
        log.warning("SetIpInterfaceEntry luid=%d metric=%d ret=%d", luid, metric, ret)
        return False
    return True

def _restore_automatic_metric(luid: int) -> bool:
    """Hand the interface metric back to Windows (used on exit)."""
    if not luid:
        return False
    row = MIB_IPINTERFACE_ROW()
    row.Family        = AF_INET
    row.InterfaceLuid = luid
    if iphlpapi.GetIpInterfaceEntry(ctypes.byref(row)) != NO_ERROR:
        return False
    manual = _user_manual_metric(luid)
    if manual is not None:
        if row.UseAutomaticMetric == 0 and row.Metric == manual:
            return True
        row.UseAutomaticMetric = 0
        row.Metric = manual
        _prepare_row_for_set(row)
        return iphlpapi.SetIpInterfaceEntry(ctypes.byref(row)) == NO_ERROR
    if row.UseAutomaticMetric == 1:
        return True
    row.UseAutomaticMetric = 1
    _prepare_row_for_set(row)
    return iphlpapi.SetIpInterfaceEntry(ctypes.byref(row)) == NO_ERROR

def _set_disable_default_routes(luid: int, disable: bool) -> bool:
    if not luid:
        return False
    row = MIB_IPINTERFACE_ROW()
    row.Family        = AF_INET
    row.InterfaceLuid = luid
    ret = iphlpapi.GetIpInterfaceEntry(ctypes.byref(row))
    if ret != NO_ERROR:
        log.warning("GetIpInterfaceEntry (DDR) luid=%d ret=%d", luid, ret)
        return False
    want = 1 if disable else 0
    # route_guard calls this four times a second on two adapters.  Read first,
    # write only on an actual change — otherwise this alone produces thousands
    # of redundant syscalls and log lines per session.
    if row.DisableDefaultRoutes == want:
        return True
    row.DisableDefaultRoutes = want
    _prepare_row_for_set(row)
    ret = iphlpapi.SetIpInterfaceEntry(ctypes.byref(row))
    if ret != NO_ERROR:
        log.warning("SetIpInterfaceEntry (DDR) luid=%d disable=%s ret=%d",
                    luid, disable, ret)
        return False
    log.info("DisableDefaultRoutes luid=%d -> %s", luid, disable)
    return True

# ── IPv6 that follows the active link ───────────────────────────────────
#
# Everything above steers IPv4.  Windows prefers IPv6 whenever a link offers
# it, so a standby with IPv6 (phone tethers nearly always have it) would carry
# traffic whatever the IPv4 metrics said.  The original answer was to unbind
# IPv6 from every managed adapter for the session — effective, but blunt: no
# IPv6 at all while the tool runs, an adapter reset each time the binding
# flips, and a setting that has to be put back afterwards.
#
# With "ipv6": "follow" in this machine's section of sparenet_settings.json, IPv6
# stays bound and is steered instead, with the same two per-interface knobs
# used for IPv4: the link carrying traffic keeps its IPv6 default route at
# metric 1; every standby is told to ignore IPv6 default routes, so nothing can
# leave through it over IPv6.  On a switch the two swap.  Nothing is deleted —
# a router advertisement's route is ignored, not removed — and on exit every
# interface is handed back exactly as it was found.
_IPV6_FOLLOW = [False]
_v6_prev: dict[int, tuple[int, int, int]] = {}    # luid -> (automatic?, metric, ignore routes?)
_v6_warned: set = set()


def _v6_row(luid: int):
    """The IPv6 interface row for an adapter, or None if IPv6 is not bound."""
    row = MIB_IPINTERFACE_ROW()
    row.Family        = AF_INET6
    row.InterfaceLuid = luid
    return row if iphlpapi.GetIpInterfaceEntry(ctypes.byref(row)) == NO_ERROR else None


def _v6_write(luid: int, auto: int, metric: int, ignore: int) -> bool:
    row = _v6_row(luid)
    if row is None:
        return False
    if (int(row.DisableDefaultRoutes) == ignore and int(row.UseAutomaticMetric) == auto
            and (auto == 1 or int(row.Metric) == metric)):
        return True
    _v6_prev.setdefault(int(luid), (int(row.UseAutomaticMetric), int(row.Metric),
                                    int(row.DisableDefaultRoutes)))
    row.DisableDefaultRoutes = ignore
    row.UseAutomaticMetric   = auto
    if not auto:
        row.Metric = metric
    ret = iphlpapi.SetIpInterfaceEntry(ctypes.byref(row))
    if ret != NO_ERROR:
        if luid not in _v6_warned:
            _v6_warned.add(luid)
            log.warning("IPv6: could not steer luid=%d (SetIpInterfaceEntry ret=%d)",
                        luid, ret)
        return False
    log.info("IPv6: luid=%d %s", luid,
             "ignores default routes (standby)" if ignore else
             ("carries IPv6 (active)" if not auto else "handed back to Windows"))
    return True


def _steer_ipv6(target_luid: int, luids) -> None:
    """IPv6 leaves by the active link only.  No-op unless "ipv6": "follow"."""
    if not _IPV6_FOLLOW[0] or not target_luid or stop_event.is_set():
        return
    for luid in luids:
        if luid:
            if luid == target_luid:
                _v6_write(luid, 0, 1, 0)
            else:
                _v6_write(luid, 0, 9000, 1)


def _release_ipv6(luids, final: bool = False) -> None:
    """Hand IPv6 on these interfaces back as it was found."""
    for luid in luids:
        prev = _v6_prev.get(int(luid or 0))
        if not luid or prev is None:
            continue
        _v6_write(luid, prev[0], prev[1], prev[2])
        if final:
            _v6_prev.pop(int(luid), None)


# ── Default-route metric pinning ────────────────────────────────────────
# (route metric, InterfaceLuid) -> metric we found there before touching it.
_route_metric_prev: dict[tuple[int, int], int] = {}
_route_pin_lock = threading.Lock()

_ACTIVE_ROUTE_METRIC  = 1
_STANDBY_ROUTE_METRIC = 9000


_last_flush = [0.0]
_FLUSH_MIN_GAP = 2.0


def _flush_destination_cache() -> None:
    """Drop the path cache so the next connection re-decides which link to use.

    Without this a switch only affects sockets opened afterwards.  Windows
    remembers the chosen source address and next hop per destination, so a
    speed test run moments after a switch can still be pinned to the link it
    was told to stop using — which looks exactly like the switch never happened.

    Rate-limited because the route guard runs at 250ms and would otherwise
    launch a netsh process four times a second while a hijack is being fought.
    """
    now = time.monotonic()
    if now - _last_flush[0] < _FLUSH_MIN_GAP:
        return
    _last_flush[0] = now
    try:
        subprocess.run(["netsh", "interface", "ipv4", "delete", "destinationcache"],
                       capture_output=True, timeout=5, creationflags=0x08000000)
    except Exception as ex:
        log.debug("destinationcache flush failed: %s", ex)


def _pin_default_route_metrics(target_luid: int) -> int:
    """Give the active link the lowest-metric default route and demote the rest.

    Walks the live IPv4 forwarding table rather than guessing, so routes the
    HUD never created — the ones DHCP installs on a link the moment it comes
    up, which are the actual culprits — are demoted too.  Nothing is deleted:
    a standby keeps its route, stays reachable and stays probeable, it just
    stops being the one Windows prefers.  Every original metric is remembered
    so exit can put the table back exactly as it was.
    """
    if not target_luid or not _ROUTE2_API or stop_event.is_set():
        return 0
    table_ptr = ctypes.POINTER(MIB_IPFORWARD_TABLE2)()
    try:
        ret = iphlpapi.GetIpForwardTable2(AF_INET, ctypes.byref(table_ptr))
        if ret != NO_ERROR or not table_ptr:
            log.debug("GetIpForwardTable2 ret=%d", ret)
            return 0
    except Exception as ex:
        log.debug("GetIpForwardTable2 unavailable: %s", ex)
        return 0

    changed = 0
    first_taken = False
    try:
        count = int(table_ptr.contents.NumEntries)
        rows  = ctypes.cast(
            ctypes.byref(table_ptr.contents.Table),
            ctypes.POINTER(MIB_IPFORWARD_ROW2 * count),
        ).contents
        for i in range(count):
            row = rows[i]
            if row.DestinationPrefix.PrefixLength != 0:
                continue                       # only 0.0.0.0/0 matters here
            if row.DestinationPrefix.Prefix.si_family != AF_INET:
                continue
            want = (_ACTIVE_ROUTE_METRIC if row.InterfaceLuid == target_luid
                    else _STANDBY_ROUTE_METRIC)
            key = (int(row.InterfaceLuid), int(row.InterfaceIndex))
            if row.Metric == want:
                # A route found already carrying one of OUR values was left by
                # a session that died without tidying up.  Windows' own value
                # for a DHCP default route is 0; record that, or this route is
                # never put back (seen: Wi-Fi left at 9000 after a crash).
                if row.Metric == _STANDBY_ROUTE_METRIC:
                    with _route_pin_lock:
                        if key not in _route_metric_prev:
                            _route_metric_prev[key] = 0
                            first_taken = True
                continue
            with _route_pin_lock:
                if key not in _route_metric_prev:
                    _route_metric_prev[key] = int(row.Metric)
                    first_taken = True
            before     = int(row.Metric)
            row.Metric = want
            ret = iphlpapi.SetIpForwardEntry2(ctypes.byref(row))
            if ret == NO_ERROR:
                changed += 1
                log.info("Route metric: ifindex=%d 0.0.0.0/0 %d -> %d%s",
                         row.InterfaceIndex, before, want,
                         "  [ACTIVE]" if want == _ACTIVE_ROUTE_METRIC else "")
            else:
                log.debug("SetIpForwardEntry2 ifindex=%d ret=%d",
                          row.InterfaceIndex, ret)
    except Exception as ex:
        log.warning("Route metric pin failed: %s", ex)
    finally:
        try:
            iphlpapi.FreeMibTable(table_ptr)
        except Exception:
            pass
    if first_taken:
        # A route's original metric was just recorded for the first time; the
        # deadman has to carry it, or a crash leaves this route pinned.
        _plant_deadman(reason="route metric recorded")
    return changed


def _restore_route_metrics() -> None:
    """Hand every default route back the metric it had before we started."""
    with _route_pin_lock:
        saved = dict(_route_metric_prev)
        _route_metric_prev.clear()
    if not saved or not _ROUTE2_API:
        return
    table_ptr = ctypes.POINTER(MIB_IPFORWARD_TABLE2)()
    try:
        if iphlpapi.GetIpForwardTable2(AF_INET, ctypes.byref(table_ptr)) != NO_ERROR:
            return
    except Exception:
        return
    try:
        count = int(table_ptr.contents.NumEntries)
        rows  = ctypes.cast(
            ctypes.byref(table_ptr.contents.Table),
            ctypes.POINTER(MIB_IPFORWARD_ROW2 * count),
        ).contents
        for i in range(count):
            row = rows[i]
            if row.DestinationPrefix.PrefixLength != 0:
                continue
            before = saved.get((int(row.InterfaceLuid), int(row.InterfaceIndex)))
            if before is None or row.Metric == before:
                continue
            row.Metric = before
            if iphlpapi.SetIpForwardEntry2(ctypes.byref(row)) == NO_ERROR:
                log.info("Route metric restored: ifindex=%d 0.0.0.0/0 -> %d",
                         row.InterfaceIndex, before)
    except Exception as ex:
        log.debug("Route metric restore failed: %s", ex)
    finally:
        try:
            iphlpapi.FreeMibTable(table_ptr)
        except Exception:
            pass


def _gateway_for(iface_name: str, ifindex: int = 0) -> str | None:
    """IPv4 default gateway of an adapter — live, then remembered, then asked for.

    Three sources in order of cost, because the live one is the one that
    disappears at precisely the wrong moment.
    """
    try:
        # Deliberately uncached: this is called while a route is being brought
        # up, which is exactly when a 200ms-old answer would be the wrong one.
        buf  = _get_adapters_buf(max_age=0.0)
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            if addr.contents.FriendlyName == iface_name:
                gw_ptr = addr.contents.FirstGatewayAddress
                if gw_ptr:
                    gw = ctypes.cast(gw_ptr, ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS))
                    ip = _sockaddr_to_ipv4(gw.contents.Address.lpSockaddr)
                    if ip:
                        with _gateway_lock:
                            _gateway_cache[iface_name] = ip
                        return ip
                break
            addr = addr.contents.Next
    except Exception as ex:
        log.debug("_gateway_for(%s) live lookup failed: %s", iface_name, ex)

    with _gateway_lock:
        cached = _gateway_cache.get(iface_name)
    if cached:
        log.info("Using remembered gateway %s for %s", cached, iface_name)
        return cached

    if ifindex:
        rows = _ps_json(
            f"$c = Get-NetIPConfiguration -InterfaceIndex {ifindex} "
            "-ErrorAction SilentlyContinue; "
            "if ($c -and $c.IPv4DefaultGateway) "
            "{ [pscustomobject]@{gw=$c.IPv4DefaultGateway.NextHop} | ConvertTo-Json -Compress }",
            timeout=8,
        )
        for row in (rows or []):
            gw = row.get("gw")
            if gw and gw != "0.0.0.0":
                with _gateway_lock:
                    _gateway_cache[iface_name] = gw
                log.info("Gateway for %s resolved via Get-NetIPConfiguration: %s",
                         iface_name, gw)
                return gw
    return None


def _ensure_default_route(iface_name: str, ifindex: int) -> bool:
    """Give an adapter a default route if the stack has not made one yet.

    Only used on the forced (manual) path.  A freshly attached phone tether can
    have an address and a gateway a beat before Windows installs 0.0.0.0/0, and
    the whole point of the manual button is not to wait.
    """
    gw = _gateway_for(iface_name, ifindex)
    if not gw:
        log.warning("No gateway known for %s - cannot force a default route", iface_name)
        return False
    try:
        r = subprocess.run(
            ["route", "add", "0.0.0.0", "mask", "0.0.0.0", gw,
             "if", str(ifindex), "metric", "1"],
            capture_output=True, timeout=3, creationflags=0x08000000,
        )
        ok = r.returncode == 0
        log.info("Forced default route via %s on %s (ifindex=%d): %s",
                 gw, iface_name, ifindex, "ok" if ok else "failed")
        return ok
    except Exception as ex:
        log.warning("route add on %s failed: %s", iface_name, ex)
        return False


def apply_route(target_name: str, force: bool = False, reason: str = "") -> None:
    # A manual click WAITS for an apply already in flight; it does not give up.
    #
    # This used to be a bare `if state["route_applying"]: return`, which meant
    # any click that landed inside another switch — a sentinel escape, an AUTO
    # promotion, or simply the tail of the user's own previous click — was
    # dropped on the floor without a trace in the log.  From the outside that
    # is indistinguishable from a dead button, and it is the whole of the
    # "clicking an SSID doesn't take control" complaint: the click was never
    # refused, it was never processed.  An automatic caller still backs off
    # immediately, because there is always another pass coming for it.
    deadline = time.monotonic() + (MANUAL_APPLY_WAIT if force else 0.0)
    while True:
        # Never once shutdown has begun.  Cleanup puts the routing table back
        # the way Windows had it; an apply landing after that re-pins it, and
        # the machine is left with this program's metrics and nobody running
        # to manage them.
        if stop_event.is_set():
            return
        with state_lock:
            if not state["route_applying"]:
                state["route_applying"] = True
                break
        if time.monotonic() >= deadline:
            log.info("apply_route(%s) skipped – another apply is in flight%s",
                     target_name, f" [{reason}]" if reason else "")
            return
        time.sleep(0.02)

    with state_lock:
        # The name was chosen up to MANUAL_APPLY_WAIT ago.  If the hot-plug
        # thread renamed the roles in the meantime it belongs to nobody now,
        # and a target nobody owns is one the sentinel and the guard cannot
        # act on at all — so it is refused rather than adopted.
        if _key_for_name(target_name) is None:
            state["route_applying"] = False
            log.warning("apply_route(%s) ignored – no adapter role has that name "
                        "any more%s", target_name, f" [{reason}]" if reason else "")
            return
        state["active_target"]  = target_name
        state["last_switch_ts"] = time.monotonic()
        # Every link is checked at the full rate for a while after a switch.
        _radar_wake_until[0] = time.monotonic() + STANDBY_WAKE_SECS
        luids = {WIFI_NAME: state["wifi_luid"],
                 ETH_NAME:  state["eth_luid"],
                 USB_NAME:  state["usb_luid"]}
        indices = {WIFI_NAME: state["wifi_idx"],
                   ETH_NAME:  state["eth_idx"],
                   USB_NAME:  state["usb_idx"]}
        name_to_key = {WIFI_NAME: "wifi", ETH_NAME: "eth", USB_NAME: "usb"}

    try:
        # Step 1 (the metric flip) now happens AFTER the safety gate below.  It
        # used to run first, so a switch the gate then refused had already
        # handed the unready target metric 1 and demoted every working link
        # to 9000 — the routing table said one thing and the gate another.

        # Step 2: Allow target to carry default route
        target_luid = luids.get(target_name, 0)
        if target_luid:
            _set_disable_default_routes(target_luid, False)

        # Step 3: SAFETY GATE
        #
        # A manual click (force=True) skips the radar-stability half of the
        # gate.  It still may not skip the "does this link actually have a way
        # out" half -- blocking every other adapter in favour of one that cannot
        # route would take the machine offline, which is the exact opposite of a
        # failsafe.  If the target has no default route yet we try to install one
        # from its DHCP gateway rather than simply giving up.
        target_idx = indices.get(target_name, 0)
        target_key = name_to_key.get(target_name)
        target_stable = state.get(f"{target_key}_stable", False) if target_key else False
        target_has_route = bool(target_idx) and adapter_has_default_route(target_idx)

        if force and target_idx and not target_has_route:
            if _ensure_default_route(target_name, target_idx):
                target_has_route = adapter_has_default_route(target_idx)

        target_ready = target_has_route and (force or target_stable)

        if target_ready:
            log.info("Switching to %s (ifindex=%d)%s%s", target_name, target_idx,
                     " [FORCED]" if force else "",
                     f" [{reason}]" if reason else "")
            if reason in RESCUE_REASONS:
                _note_rescue(reason)
            if force:
                # Keep route_guard from unwinding this before the radar has had
                # time to agree that the new link is fine.
                with state_lock:
                    state["force_until"] = time.monotonic() + FORCE_ENFORCE_SECS

            for name, luid in luids.items():
                if not luid: continue
                metric = 1 if name == target_name else 9000
                if _set_interface_metric(luid, metric):
                    log.debug("Metric: %s luid=%d -> %d", name, luid, metric)

            # STANDBY LINKS ARE LEFT INTACT.  Do not "tidy up" this block by
            # blocking or deleting their default routes.
            #
            # Deleting a standby's default route is a one-way door: Windows will
            # not re-create one it was told to drop.  The link then becomes
            # unreachable, unprobeable — it reads as dead forever — and
            # unswitchable, because the readiness check needs the very route that
            # was destroyed.  A standby is a warm spare and must stay routable.
            #
            # Metric 1 on the target against 9000 on the rest already decides
            # which link Windows uses.  route_guard escalates only if that
            # demonstrably fails to hold.
            for name, luid in luids.items():
                if name == target_name or not luid: continue
                _set_disable_default_routes(luid, False)

            # Step 3b: pin the ROUTE metrics as well.  The interface metric set
            # in step 1 is only half of the comparison Windows makes; a default
            # route DHCP just installed on a standby link can still win on the
            # sum.  This is what stops a standby quietly taking the traffic.
            if target_luid:
                _pin_default_route_metrics(target_luid)
                _steer_ipv6(target_luid, luids.values())
            _flush_destination_cache()
        else:
            # A not-yet-qualified link at launch is the normal case, not a
            # fault — it is logged every start — so it only warns when the
            # refusal is a surprise: a forced switch, or a qualified link.
            (log.warning if (force or target_stable or not target_key) else log.info)(
                "Target %s not ready (has_route=%s stable=%s force=%s) – "
                "keeping fallback paths so the machine stays online",
                target_name, target_has_route, target_stable, force)
            for name, luid in luids.items():
                if name == target_name or not luid: continue
                _set_disable_default_routes(luid, False)

        # Step 4: Flush DNS
        if _dnsapi is not None:
            try:
                _dnsapi.DnsFlushResolverCache()
            except Exception as ex:
                log.debug("DnsFlushResolverCache failed: %s", ex)

    finally:
        with state_lock:
            state["route_applying"] = False

def _apply_route_async(target_name: str, force: bool = False, reason: str = "") -> None:
    threading.Thread(target=apply_route, args=(target_name, force, reason),
                     daemon=True).start()

# ═══════════════════════════════════════════════════════════════
#  ROUTE GUARD THREAD (stability‑aware)
# ═══════════════════════════════════════════════════════════════
_hijack_strikes: dict[str, int]   = {}
_guard_blocks:   dict[str, float] = {}   # name -> monotonic ts the block may lift

# The guard runs at 250ms.  Re-reading and re-pinning the forwarding table that
# often is wasteful when nothing is wrong, so on the healthy path it is done
# once every ROUTE_PIN_EVERY_TICKS passes — 2 seconds, comfortably faster than
# a DHCP renewal or a link coming up.
ROUTE_PIN_EVERY_TICKS = 8
_route_recheck = [0]


def _manual_route_expired(missing_since: float | None, manual_since: float,
                          now: float, grace: float = MANUAL_GRACE) -> bool:
    """Has a manual pick been without a default route for the whole grace?

    Both clocks matter.  The pick must be older than the grace (a fresh click
    gets its chance to come up), AND the route must have been missing for the
    grace without a break.  This used to test only the first: any manual pick
    older than six seconds was released the instant its route was missing for
    a single 250ms pass — a DHCP renewal, a roam — while the log claimed it had
    been routeless "for 6s".  That is a deliberate click quietly undone.
    """
    if missing_since is None:
        return False
    return (now - manual_since) > grace and (now - missing_since) > grace


def route_guard_thread() -> None:
    log.info("Route guard thread started (250ms enforcement loop)")
    # When the current target was first seen without a default route, for the
    # manual-pick grace.  Keyed by target so a switch starts a fresh clock.
    missing: dict = {"target": None, "since": None}
    while not stop_event.is_set():
        try:
            time.sleep(0.25)
            if stop_event.is_set():
                break             # cleanup may already be restoring the table

            with state_lock:
                # Nothing measured yet — launch, a resume, or a role change whose
                # per-role figures still describe the previous adapters.
                if state["route_applying"] or state["radar_passes"] == 0:
                    continue
                target = state["active_target"]
                indices = {
                    WIFI_NAME: state["wifi_idx"],
                    ETH_NAME:  state["eth_idx"],
                    USB_NAME:  state["usb_idx"],
                }
                luids = {
                    WIFI_NAME: state["wifi_luid"],
                    ETH_NAME:  state["eth_luid"],
                    USB_NAME:  state["usb_luid"],
                }
                name_to_key = {WIFI_NAME: "wifi", ETH_NAME: "eth", USB_NAME: "usb"}
                target_key = name_to_key.get(target)
                target_stable = state.get(f"{target_key}_stable", False) if target_key else False
                manual_lock  = state["manual_lock"]
                manual_since = state["manual_since"]
                force_until  = state["force_until"]

            # One read of the routing table serves both the guard and the UI.
            #
            # Ownership comes from route_owner_ifindex, not from the lowest
            # route metric in this table.  The table alone omits the interface
            # half of the metric, which is how a tether could carry every byte
            # while both the tile and the leak detector believed Wi-Fi held the
            # route.  See route_owner_ifindex for the full account.
            routes = _default_route_table()
            all_default_idxs = {i for i, _ in routes}
            owner = route_owner_ifindex(routes)
            with state_lock:
                state["route_owner_idx"] = owner

            target_idx = indices.get(target, 0)
            if not target_idx:
                missing["target"], missing["since"] = None, None
                continue

            target_has_route = target_idx in all_default_idxs
            now_m = time.monotonic()
            if missing["target"] != target:
                missing["target"], missing["since"] = target, None
            if target_has_route:
                missing["since"] = None
            elif missing["since"] is None:
                missing["since"] = now_m

            # A manual pick is enforced immediately; it does not serve the
            # stability hold-down first.  Without the manual_lock term here the
            # guard wakes 250ms after any manual switch, sees target_stable as
            # False, and lifts everything apply_route just set.
            enforce = (target_stable or manual_lock
                       or time.monotonic() < force_until)

            if not enforce:
                for name, luid in luids.items():
                    if name == target or not luid:
                        continue
                    _set_disable_default_routes(luid, False)
                continue

            if not target_has_route:
                # Failsafe beats preference: if a manually chosen link cannot
                # route for longer than the grace period, give control back.
                if manual_lock and _manual_route_expired(missing["since"],
                                                         manual_since, now_m):
                    log.warning("Manual target %s has had no default route for %.0fs "
                                "– releasing back to AUTO", target,
                                now_m - missing["since"])
                    with state_lock:
                        # Only if it is still the same manual pick: the user may
                        # have clicked again while this pass was running.
                        if (state["manual_lock"] and state["active_target"] == target
                                and state["manual_since"] == manual_since):
                            state["manual_lock"] = False
                            state["auto_mode"]   = True
                for name, luid in luids.items():
                    if name == target or not luid:
                        continue
                    _set_disable_default_routes(luid, False)
                continue

            # A standby holding a default route is normal and wanted.  What
            # matters is only whether Windows PREFERS the target.  Respond in
            # proportion: re-assert metrics first, block a genuine offender only
            # if metrics repeatedly fail, and always release the block again.
            if stop_event.is_set():
                break

            # Release blocks we placed, once they have served their minimum term
            # and are no longer stealing the route.
            for name in list(_guard_blocks):
                # .get, not [...]: the sentinel and the hot-plug thread both
                # clear this table, and can do so between the list() above and
                # this lookup.
                until = _guard_blocks.get(name)
                if until is None or now_m < until:
                    continue
                if name == target or indices.get(name, 0) != owner:
                    luid = luids.get(name, 0)
                    if luid:
                        _set_disable_default_routes(luid, False)
                    _guard_blocks.pop(name, None)
                    log.info("Guard: released block on %s", name)

            if owner == target_idx:
                _hijack_strikes.clear()
                # Keep the route metrics pinned even while nothing is wrong.  A
                # standby that reconnects, or a DHCP lease that renews, installs
                # a fresh default route with a fresh metric at a moment nothing
                # else in the program is watching for; catching it here means it
                # is demoted within 250ms rather than after it has already
                # carried a speed test's worth of traffic.
                _route_recheck[0] += 1
                if _route_recheck[0] >= ROUTE_PIN_EVERY_TICKS:
                    _route_recheck[0] = 0
                    _pin_default_route_metrics(luids.get(target, 0))
                    _steer_ipv6(luids.get(target, 0), luids.values())
                continue

            # Someone else is carrying the traffic.
            n = _hijack_strikes.get(target, 0) + 1
            _hijack_strikes[target] = n
            for name, luid in luids.items():
                if luid:
                    _set_interface_metric(luid, 1 if name == target else 9000)
            # Re-pin the routes themselves on every strike, not just the
            # interfaces.  This is usually what actually recovers the route,
            # because the interface metric was rarely the thing that lost.
            _pin_default_route_metrics(luids.get(target, 0))
            _flush_destination_cache()
            if n == 1:
                log.info("Guard: %s should own the route but ifindex=%d does – "
                         "re-asserting interface and route metrics", target, owner)
            elif n >= HIJACK_ESCALATE_AFTER:
                for name, ifindex in indices.items():
                    if name == target or ifindex != owner or not ifindex:
                        continue
                    luid = luids.get(name, 0)
                    if luid and _set_disable_default_routes(luid, True):
                        _guard_blocks[name] = now_m + GUARD_BLOCK_SECS
                        log.warning("Guard: metrics did not hold after %d passes – "
                                    "temporarily blocking %s (%.0fs)",
                                    n, name, GUARD_BLOCK_SECS)
                _hijack_strikes[target] = 0

        except Exception as ex:
            log.warning("route_guard_thread error: %s", ex)
    log.info("Route guard thread stopped")

# ═══════════════════════════════════════════════════════════════
#  LOW-LEVEL ADAPTER QUERIES (unchanged)
# ═══════════════════════════════════════════════════════════════
# Last known IPv4 gateway per adapter.
#
# GetAdaptersAddresses derives FirstGatewayAddress from the routing table, so
# the moment a default route is gone the gateway is gone with it — precisely
# when it is needed to put the route back.  Every gateway ever seen is
# therefore remembered.
_gateway_cache: dict[str, str] = {}
_gateway_lock = threading.Lock()


def _sockaddr_to_ipv4(lp: int) -> str | None:
    try:
        sa = ctypes.cast(lp, ctypes.POINTER(SOCKADDR_IN))
        if sa.contents.sin_family != AF_INET:
            return None
        raw = sa.contents.sin_addr
        ip  = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"
        return None if ip in ("0.0.0.0", "255.255.255.255") else ip
    except Exception:
        return None


def snapshot_adapters() -> dict[str, tuple]:
    try:
        buf  = _get_adapters_buf()
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        result = {}
        while addr:
            name = addr.contents.FriendlyName
            gw_ptr = addr.contents.FirstGatewayAddress
            if gw_ptr:
                gw = ctypes.cast(gw_ptr, ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS))
                gw_ip = _sockaddr_to_ipv4(gw.contents.Address.lpSockaddr)
                if gw_ip:
                    with _gateway_lock:
                        if _gateway_cache.get(name) != gw_ip:
                            _gateway_cache[name] = gw_ip
                            log.info("Gateway learned: %s -> %s", name, gw_ip)
            ip   = None
            ua   = addr.contents.FirstUnicastAddress
            if ua:
                sa  = ctypes.cast(ua.contents.Address.lpSockaddr, ctypes.POINTER(SOCKADDR_IN))
                raw = sa.contents.sin_addr
                ip  = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"
                if ip.startswith("169.254"):
                    ip = None
            result[name] = (
                addr.contents.OperStatus,
                addr.contents.Luid,
                addr.contents.IfIndex,
                addr.contents.IfType,
                ip,
            )
            addr = addr.contents.Next
        return result
    except Exception:
        return {}

def get_traffic(luid: int) -> tuple[int, int, int, int]:
    """(in_octets, out_octets, rx_link_bps, tx_link_bps).

    The link speeds come back from the same structure at no extra cost, and
    they are the only hard ceiling available on what a reading can legitimately
    be.  A rate above the negotiated speed of the adapter is not a fast link,
    it is an arithmetic error — a stale counter dumping several seconds of
    traffic into one sample — and it is worth being able to say so.
    """
    if not luid:
        return 0, 0, 0, 0
    row = MIB_IF_ROW2()
    row.InterfaceLuid = luid
    for attempt in (0, 1):
        if iphlpapi.GetIfEntry2(ctypes.byref(row)) == NO_ERROR:
            return (row.InOctets, row.OutOctets,
                    row.ReceiveLinkSpeed, row.TransmitLinkSpeed)
        if attempt == 0:
            time.sleep(0.01)
    return 0, 0, 0, 0

# One worker for every probe the radar can have in flight at once: three links
# times (TCP_TARGETS + UDP_TARGETS).  It used to be nine for fifteen probes.  A
# probe that is still running cannot be cancelled, so a link that is up but
# dead pins five workers for the full LATENCY_FENCE — and with two such links
# the healthy third's probes sat queued until its own deadline passed, scoring
# a working link as a miss.  That is a failover caused by the measurement.
_PROBES_PER_LINK  = len(TCP_TARGETS) + len(UDP_TARGETS)
_ping_executor    = ThreadPoolExecutor(max_workers=3 * (_PROBES_PER_LINK + 1) + 1,
                                       thread_name_prefix="ping")
_adapter_executor = ThreadPoolExecutor(max_workers=6, thread_name_prefix="adapter")
_ssid_executor    = ThreadPoolExecutor(max_workers=3, thread_name_prefix="ssid")
# The sentinel gets its own pool so a busy radar sweep can never delay the one
# probe that matters: the link currently carrying the call.
_sentinel_executor = ThreadPoolExecutor(max_workers=6, thread_name_prefix="sentinel")

class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that leaves by a named interface.

    source_address alone has the same weakness as bind(): it sets the source
    field without steering the packet, so the captive-portal check would be
    answered by whichever link owned the route rather than the one being
    tested — and every standby would look like it was behind a portal.
    """

    def __init__(self, *a, ifindex: int = 0, **kw):
        self._ifindex = ifindex
        super().__init__(*a, **kw)

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        src = self.source_address or (None, 0)
        if src[0]:
            try:
                _bind_to_interface(self.sock, src[0], self._ifindex)
            except OSError as ex:
                raise _BindFailed(ex) from ex
        self.sock.connect((self.host, self.port))


class _BindFailed(OSError):
    """The source address could not be bound — the adapter has lost it."""


# ── Security software that redirects TCP ────────────────────────────────
# Endpoint agents such as Forcepoint, Zscaler or Netskope intercept every TCP
# connection and hand it to a proxy on 127.0.0.1.  On such a machine a TCP
# socket pinned to a real adapter with IP_UNICAST_IF cannot be connected at all:
# connect() fails with WSAEADDRNOTAVAIL (10049), because the redirect target is
# not reachable from that interface.  Unpinned, it "connects" in a millisecond
# to the local proxy, which proves nothing about the link.
#
# Counted as a probe failure, that made every link on such a laptop read
# "No internet" for ever and never qualify, while it was carrying traffic
# perfectly well.  So 10049 at CONNECT time is recognised for what it is —
# "TCP cannot be pinned on this machine", not "this link is dead" — and the
# verdict is left to the DNS probes, which are UDP, are not redirected, and do
# test the link.  (10049 at BIND time is different: the adapter no longer owns
# that address, which is a genuine failure and still scored as one.)
_WSAEADDRNOTAVAIL = 10049
_tcp_pin_blocked = [False]
_tcp_pin_sightings = [0]


def _is_pin_redirect(ex: BaseException) -> bool:
    return (isinstance(ex, OSError) and not isinstance(ex, _BindFailed)
            and getattr(ex, "winerror", None) == _WSAEADDRNOTAVAIL)


def _note_tcp_pin_blocked() -> None:
    # Several sightings before it is believed machine-wide, so one stale
    # interface index during a re-plug cannot switch the latency source.
    _tcp_pin_sightings[0] += 1
    if not _tcp_pin_blocked[0] and _tcp_pin_sightings[0] >= 6:
        _tcp_pin_blocked[0] = True
        log.warning("TCP connections cannot be pinned to an adapter on this machine "
                    "(WinError 10049 – a security agent is redirecting TCP to a local "
                    "proxy).  Link health is judged by the DNS probes instead, and "
                    "captive-portal detection is unavailable here.")


# ── The web check: does this link deliver the page that was asked for? ──
#
# This is the check that tells a link with data from one without.  A phone
# whose bundle has run out, and a hotel network before sign-in, both keep the
# adapter up and usually keep answering DNS and even TCP handshakes; what they
# cannot do is return the exact contents of a known page, because they answer
# every web request with their own top-up or sign-in page.
#
# Two things about it used to be wrong, and both mattered for failover:
#
#   * The test host's NAME was looked up through Windows' resolver, which asks
#     whichever link currently owns the route.  If THAT link was the one out of
#     data, its carrier answered the lookup with the top-up page's address, and
#     every other link was then tested against that address, failed, and read
#     "No internet" — the healthy standby was condemned by the dead link, and
#     there was nothing left to fail over to.  The name is now looked up
#     through the link being tested, and remembered per link.
#   * There was one witness.  One server having a slow moment on a mobile line
#     scored as a failed check, which is where an idle hotspot's "20% loss"
#     came from.  A second, independent witness is asked when the first does
#     not answer at all.  A WRONG answer from the first is a portal and needs
#     no second opinion.
_CPT_ADDR_TTL = 300.0
_cpt_addr: dict[tuple, tuple[float, list[str]]] = {}


def _dns_a_query(host: str) -> tuple[bytes, bytes]:
    txid = os.urandom(2)
    qname = b"".join(bytes([len(p)]) + p for p in host.encode("ascii").split(b".")) + b"\x00"
    return txid, txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"


def _dns_a_records(txid: bytes, resp: bytes) -> list[str]:
    """IPv4 addresses in a DNS reply (following nothing, trusting nothing)."""
    try:
        if len(resp) < 12 or resp[:2] != txid or not resp[2] & 0x80 or resp[3] & 0x0F:
            return []
        qd, an = int.from_bytes(resp[4:6], "big"), int.from_bytes(resp[6:8], "big")

        def skip_name(i: int) -> int:
            while True:
                n = resp[i]
                if n == 0:
                    return i + 1
                if n & 0xC0 == 0xC0:
                    return i + 2
                i += 1 + n

        i = 12
        for _ in range(qd):
            i = skip_name(i) + 4
        out: list[str] = []
        for _ in range(an):
            i = skip_name(i)
            rtype = int.from_bytes(resp[i:i + 2], "big")
            rdlen = int.from_bytes(resp[i + 8:i + 10], "big")
            i += 10
            if rtype == 1 and rdlen == 4:
                out.append(".".join(str(b) for b in resp[i:i + 4]))
            i += rdlen
        return out
    except Exception:
        return []


def _resolve_pinned(host: str, src_ip: str, ifindex: int,
                    key: str | None = None) -> list[str]:
    """Addresses for `host`, looked up THROUGH this link.  Cached per link."""
    ck = (ifindex, src_ip, host)
    now = time.monotonic()
    hit = _cpt_addr.get(ck)
    if hit and now < hit[0]:
        return hit[1]
    servers = list(UDP_TARGETS)
    local = _local_dns.get(key) if key else None
    if local:
        servers.insert(0, local)
    addrs: list[str] = []
    txid, query = _dns_a_query(host)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            _bind_to_interface(s, src_ip, ifindex)
            for srv in servers:
                try:
                    s.sendto(query, (srv, 53))
                except OSError:
                    pass
            deadline = now + 0.6
            while not addrs:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                s.settimeout(left)
                addrs = _dns_a_records(txid, s.recv(1024))
    except Exception:
        pass
    if not addrs:
        # Last resort: Windows' own resolver.  Not tied to this link, so its
        # answer is held only briefly.
        try:
            addrs = [socket.gethostbyname(host)]
            _cpt_addr[ck] = (now + 30.0, addrs)
            return addrs
        except Exception:
            return hit[1] if hit else []
    _cpt_addr[ck] = (now + _CPT_ADDR_TTL, addrs)
    return addrs


def _http_get_pinned(addr: str, host: str, path: str, src_ip: str, ifindex: int,
                     timeout: float) -> tuple[int, str, str]:
    """(status, content type, first bytes of the body) from one address."""
    conn = _PinnedHTTPConnection(addr, 80, timeout=timeout,
                                 source_address=(src_ip, 0), ifindex=ifindex)
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": "Microsoft NCSI",
                                           "Connection": "close"})
        resp = conn.getresponse()
        ctype = (resp.getheader("Content-Type") or "").lower()
        body = resp.read(64).decode("utf-8", errors="replace").strip()
        return int(resp.status), ctype, body
    finally:
        try: conn.close()
        except Exception: pass


# (host, path, timeout, judge(status, content type, body) -> bool)
_CPT_WITNESSES = (
    (_CPT_HOST, _CPT_PATH, _CPT_TIMEOUT,
     lambda st, ct, body: st == 200 and "html" not in ct and body == _CPT_EXPECTED),
    ("connectivitycheck.gstatic.com", "/generate_204", 1.0,
     lambda st, ct, body: st == 204 and not body),
)


def _http_captive_check(src_ip: str, ifindex: int = 0,
                        key: str | None = None) -> bool | None:
    """True = real internet, False = no internet or a captive portal,
    None = cannot be tested on this machine (see _is_pin_redirect)."""
    if not src_ip:
        return False
    for host, path, timeout, judge in _CPT_WITNESSES:
        addrs = _resolve_pinned(host, src_ip, ifindex, key)
        if not addrs:
            continue
        try:
            st, ct, body = _http_get_pinned(addrs[0], host, path, src_ip, ifindex, timeout)
        except Exception as ex:
            if _is_pin_redirect(ex):
                _note_tcp_pin_blocked()
                return None
            # No answer at all: the address may be stale, or this server is
            # having a bad moment.  Forget the address and ask the next witness.
            _cpt_addr.pop((ifindex, src_ip, host), None)
            continue
        if st >= 500:
            continue               # the witness itself is unwell; ask the other
        # An answer, right or wrong, is a verdict: the right page is internet,
        # anything else is somebody's portal standing in for it.
        return bool(judge(st, ct, body))
    return False


# A link that completes handshakes and answers DNS but returns a portal page
# for the web check — out of data, or not signed in.  Counted per link so the
# sentinel can leave it in seconds instead of waiting for the radar's window.
WALLED_STRIKES = 4
_walled: dict[str, int] = {}

# Round-trip samples per link, filled in by the ordinary health probes so the
# measurement costs nothing extra.
_rtt_hist: dict[str, deque] = {}
_rtt_lock = threading.Lock()


# The same samples again, kept per server.  The probes go to three different
# operators whose distances differ by tens of milliseconds, and they arrive in
# no particular order — so comparing each sample with the one before it
# measured the gap between SERVERS and reported it as jitter.  A steady line
# read "unsteady" all day.  Jitter is only meaningful within one server's own
# series, and latency is best judged by the nearest server.
_rtt_host: dict[str, dict[str, deque]] = {}


def _note_rtt(key: str | None, ms: float, host: str = "") -> None:
    if not key:
        return
    with _rtt_lock:
        _rtt_hist.setdefault(key, deque(maxlen=PING_WINDOW)).append(ms)
        _rtt_host.setdefault(key, {}).setdefault(
            host, deque(maxlen=PING_WINDOW)).append(ms)


# ── Ghost links: connected, answering, and carrying nothing ─────────────
#
# A mobile bundle that has run out, a hotel portal and a router whose WAN has
# been cut all look the same from here: the adapter is up, it has an address,
# and SOMETHING still answers.  Usually that something is DNS — carriers keep
# it open (or answer it themselves) so they can show a top-up page.  "Any reply
# to a DNS query" is therefore not proof of internet, and on machines where TCP
# cannot be pinned it used to be the only proof there was.
#
# Two independent witnesses close that hole, both UDP so they work everywhere:
#
#   1. DNS with a known answer.  Public resolvers are asked for dns.google and
#      the reply is accepted only if it carries our transaction id, no error,
#      and one of the two addresses that name has always had.  A walled garden
#      that answers every name with its own portal fails this at once.
#   2. NTP.  A time server echoes back a random stamp we sent, which nothing in
#      between can fake.  Some networks block NTP outright, so it is believed
#      only on a link where it has already been seen to work: "worked a minute
#      ago, silent now, while DNS still answers" is a bundle running out.
_DNS_QNAME = b"\x03dns\x06google\x00"
_DNS_TRUTH = (b"\x08\x08\x08\x08", b"\x08\x08\x04\x04")
NTP_TARGETS = ("216.239.35.0", "162.159.200.1", "216.239.35.4")  # Google, Cloudflare
GHOST_CHECK_IV  = 5.0     # seconds between NTP checks per link
GHOST_STRIKES   = 3       # silent checks in a row (~15s) before a link is a ghost
PKT_WINDOW      = 20      # per-target probe outcomes kept for the loss figure
PKT_MIN_SAMPLES = 30      # never quote packet loss on less than this
LOCAL_DNS_AFTER = 6       # failed passes before the link's own resolver is tried

_pkt_hist: dict[str, dict[str, deque]] = {}
_ghost: dict[str, dict] = {}
_hijack_logged: dict[str, float] = {}
_pub_seen: dict[str, str] = {}             # key -> address a public probe worked from
_pub_fail: dict[str, tuple] = {}           # key -> (address, failed passes)
_local_dns: dict[str, str] = {}            # key -> resolver standing in for public ones


def _dns_query() -> tuple[bytes, bytes]:
    txid = os.urandom(2)
    return txid, (txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                  + _DNS_QNAME + b"\x00\x01\x00\x01")


def _dns_answer_ok(txid: bytes, resp: bytes) -> bool:
    """A real answer from a real resolver, not merely 'something replied'."""
    return (len(resp) >= 12 and resp[:2] == txid and bool(resp[2] & 0x80)
            and (resp[3] & 0x0F) == 0
            and any(ip in resp[12:] for ip in _DNS_TRUTH))


def _note_pkt(key: str | None, host: str, ok: bool) -> None:
    if not key:
        return
    with _rtt_lock:
        _pkt_hist.setdefault(key, {}).setdefault(
            host, deque(maxlen=PKT_WINDOW)).append(1 if ok else 0)


def _dns_probe(src_ip: str, host: str, ifindex: int = 0, timeout: float = 1.5,
               key: str | None = None, tally: bool = False) -> bool:
    """One validated DNS round trip out of one specific adapter.

    `tally` is for the radar's probes to public resolvers: each outcome is
    counted on its own (see _packet_loss) and success marks the link as having
    reached the public internet from this address.
    """
    txid, query = _dns_query()
    ok = forged = False
    t0 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            _bind_to_interface(s, src_ip, ifindex)
            t0 = time.perf_counter()
            s.sendto(query, (host, 53))
            ok = _dns_answer_ok(txid, s.recv(512))
            forged = not ok
    except Exception:
        pass
    if tally and key:
        _note_pkt(key, host, ok)
        if ok:
            _pub_seen[key] = src_ip
            # Normally latency comes from the TCP handshake alone.  Where TCP
            # cannot be pinned (see _is_pin_redirect) this is the only round
            # trip there is, and without it every link would show "Checking"
            # for ever.
            if _tcp_pin_blocked[0]:
                _note_rtt(key, (time.perf_counter() - t0) * 1000.0, host)
    if forged and key:
        now = time.monotonic()
        if now - _hijack_logged.get(key, -1e9) > 120.0:
            _hijack_logged[key] = now
            log.warning("Ghost check: %s got a forged DNS reply from %s – a captive "
                        "portal or an exhausted data plan, not internet", key, host)
    return ok


def _packet_loss(key: str) -> tuple[float, int]:
    """(true per-packet loss %, samples) for a link.

    The health history scores a pass as good if ANY of five probes got through,
    so a line losing a third of its packets reads as flawless there while a
    Teams call on it is falling apart.  This counts every probe on its own.  A
    target that never answers is that target being blocked on this network,
    not loss, and is left out as long as another one is answering.
    """
    with _rtt_lock:
        per = [list(d) for d in _pkt_hist.get(key, {}).values()]
    per = [p for p in per if len(p) >= 8]
    if not per:
        return 0.0, 0
    alive = [p for p in per if sum(p) > 1]
    if not alive:
        return 100.0, sum(len(p) for p in per)
    n = sum(len(p) for p in alive)
    return 100.0 * (n - sum(sum(p) for p in alive)) / n, n


def _local_resolver_ok(key: str | None, ip: str, ifindex: int) -> bool:
    """Last resort for a network that blocks every public resolver.

    Some corporate and hotel networks drop DNS to anything but their own
    server, and on those every link used to read "No internet" for ever.  If
    the public probes have NEVER worked from this address, the link's own
    gateway is asked the same validated question instead.  A link that has
    reached the public internet and then lost it gets no such second chance —
    that is a real outage, and a dead router's cached answers must not hide it.
    """
    if not key or _pub_seen.get(key) == ip:
        _local_dns.pop(key, None)
        _pub_fail.pop(key, None)
        return False
    prev = _pub_fail.get(key)
    count = prev[1] + 1 if prev and prev[0] == ip else 1
    _pub_fail[key] = (ip, count)
    if count < LOCAL_DNS_AFTER:
        return False
    with _gateway_lock:
        gw = _gateway_cache.get(_role_name(key))
    t0 = time.perf_counter()
    if not gw or not _dns_probe(ip, gw, ifindex, 0.8, key):
        _local_dns.pop(key, None)
        return False
    _note_rtt(key, (time.perf_counter() - t0) * 1000.0, gw)
    if _local_dns.get(key) != gw:
        _local_dns[key] = gw
        log.warning("Public DNS is unreachable on %s but its own resolver (%s) "
                    "answers correctly – judging this link by that instead.  "
                    "Ghost detection is weaker on a network like this.", key, gw)
    return True


def _ntp_probe(src_ip: str, host: str, ifindex: int, timeout: float = 1.5) -> bool:
    pkt = b"\x23" + bytes(39) + os.urandom(8)      # NTPv4 client, random stamp
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            _bind_to_interface(s, src_ip, ifindex)
            s.sendto(pkt, (host, 123))
            r = s.recv(128)
            return len(r) >= 48 and (r[0] & 7) == 4 and r[24:32] == pkt[40:]
    except Exception:
        return False


def _ghost_check(key: str, ip: str, ifindex: int, g: dict) -> None:
    try:
        ok = any(_ntp_probe(ip, h, ifindex) for h in NTP_TARGETS)
        if _ghost.get(key) is not g:
            return                      # link changed network while we waited
        if ok:
            if g["ghost"]:
                log.info("Ghost check: %s is passing data again", key)
            g.update(seen=True, miss=0, ghost=False)
        elif g["seen"]:
            # Traffic actually flowing is better evidence than any probe.
            if max(state.get(f"{key}_dl", 0.0), state.get(f"{key}_ul", 0.0)) >= GHOST_TRAFFIC_MBPS:
                g["miss"] = 0
                return
            g["miss"] += 1
            if g["miss"] >= GHOST_STRIKES and not g["ghost"]:
                g["ghost"] = True
                log.warning("Ghost check: %s is connected and answers DNS but has "
                            "stopped passing data (%d checks, ~%.0fs) – treating it "
                            "as no internet", key, g["miss"], g["miss"] * GHOST_CHECK_IV)
    except Exception as ex:
        log.debug("ghost check %s: %s", key, ex)
    finally:
        g["busy"] = False


def _data_plane_ok(key: str | None, ip: str, ifindex: int) -> bool:
    """False once a link has been caught answering DNS while passing nothing.
    Never blocks: the check runs on its own thread every GHOST_CHECK_IV."""
    if not key:
        return True
    ident = (ip, state.get(f"{key}_ssid", ""))
    g = _ghost.get(key)
    if g is None or g["ident"] != ident:
        # New network on this adapter: what NTP did on the last one says
        # nothing about this one, so the witness has to earn its place again.
        g = _ghost[key] = {"ident": ident, "next": 0.0, "seen": False,
                           "miss": 0, "ghost": False, "busy": False}
    now = time.monotonic()
    if now >= g["next"] and not g["busy"]:
        g["next"], g["busy"] = now + GHOST_CHECK_IV, True
        threading.Thread(target=_ghost_check, args=(key, ip, ifindex, g),
                         daemon=True, name=f"ghost-{key}").start()
    return not g["ghost"]


def _is_ghost(key: str | None) -> bool:
    """Connected, but proven to carry no data: silent to NTP after having
    answered it (see _ghost_check), or returning a portal for the web check."""
    if not key:
        return False
    g = _ghost.get(key)
    return bool(g and g["ghost"]) or _walled.get(key, 0) >= WALLED_STRIKES


def _quality(key: str) -> tuple[float, float, int]:
    """(median latency ms, mean jitter ms, sample count) for a link."""
    with _rtt_lock:
        samples = list(_rtt_hist.get(key, ()))
        hosts = [list(d) for d in _rtt_host.get(key, {}).values() if len(d) >= 3]
    n = len(samples)
    if n == 0:
        return 0.0, 0.0, 0
    def _median(vals: list[float]) -> float:
        if not vals:
            return 0.0
        v = sorted(vals)
        m = len(v)
        return v[m // 2] if m % 2 else (v[m // 2 - 1] + v[m // 2]) / 2.0

    if hosts:
        # Per server — see _rtt_host.  Same median-of-differences as below.
        diffs = [abs(h[i] - h[i - 1]) for h in hosts for i in range(1, len(h))]
        return min(_median(h) for h in hosts), _median(diffs), n
    median = _median(samples)
    # Median of consecutive differences, not the mean.  One 400ms blip among
    # eight good samples produces a mean jitter of ~110ms -- past the threshold,
    # and it stays in the window long enough to outlast the sustain timer, so a
    # healthy link would get demoted for a single hiccup.  The median shrugs it
    # off while still reacting to a link that is genuinely unsteady.
    jitter = _median([abs(samples[i] - samples[i - 1]) for i in range(1, n)]) if n > 1 else 0.0
    return median, jitter, n


# ── Probing one specific adapter, and meaning it ────────────────────────
#
# bind() to a source address does NOT choose the outgoing interface on Windows.
# The route lookup picks the interface first and the bound address is only used
# to fill in the source field, so a probe "for" a standby link is handed to
# whichever adapter currently owns the best default route.  It leaves with a
# source address that does not belong to that adapter, the reply never comes
# back, and the standby is scored as dead.
#
# That has always been true here, but it only became visible once the route
# metrics were pinned: with the standby demoted to 9000 on the route as well as
# the interface, EVERY standby probe egressed over the active link and every
# standby read "No internet" within seconds of the other one taking over.  That
# is the "connecting the cable hijacks the network" symptom — the cable did not
# break Wi-Fi, it made Wi-Fi untestable, and a link that fails a probe is put on
# a three-minute re-qualification.
#
# IP_UNICAST_IF is the option that actually pins egress to an interface,
# independently of the routing table.  From the Microsoft documentation for
# IPPROTO_IP socket options:
#
#   "IP_UNICAST_IF ... Gets or sets the outgoing interface for sending IPv4
#    traffic. This option does not change the default interface for receiving
#    IPv4 traffic. This option is important for multihomed computers. ... This
#    DWORD parameter must be an interface index in NETWORK BYTE ORDER."
#
# The byte order is the whole trick.  Pass the index as-is and the call still
# succeeds — it is simply interpreted as a different interface, or as none —
# so getting this wrong fails silently and looks exactly like the bug it was
# meant to fix.  Supported since Vista, so there is no version to guard.
_IPPROTO_IP     = 0
_IP_UNICAST_IF  = 31
_MAX_IF_INDEX   = 0xFFFFFF        # the docs: "an interface index is 24-bit"


def _bind_to_interface(s: socket.socket, ip: str, ifindex: int) -> None:
    """Force this socket out of one specific adapter, then bind its source."""
    if 0 < ifindex <= _MAX_IF_INDEX:
        try:
            s.setsockopt(_IPPROTO_IP, _IP_UNICAST_IF, socket.htonl(ifindex))
        except OSError as ex:
            log.debug("IP_UNICAST_IF(%d) failed: %s", ifindex, ex)
    s.bind((ip, 0))


def check_internet(op: int, ip: str, key: str | None = None,
                   ifindex: int = 0) -> bool:
    if op != 1 or not ip:
        return False

    def _tcp(host: str, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(LATENCY_FENCE)
            try:
                _bind_to_interface(s, ip, ifindex)
            except Exception:
                return False
            try:
                t0 = time.perf_counter()
                s.connect((host, port))
                # TCP handshake time is a clean round-trip measurement, and we
                # were already paying for the connection.
                _note_rtt(key, (time.perf_counter() - t0) * 1000.0, host)
                return True
            except Exception as ex:
                if _is_pin_redirect(ex):
                    _note_tcp_pin_blocked()
                return False

    def _udp_dns(host: str) -> bool:
        return _dns_probe(ip, host, ifindex, LATENCY_FENCE, key, tally=True)

    futures = ([_ping_executor.submit(_tcp,     h, p) for h, p in TCP_TARGETS] +
               [_ping_executor.submit(_udp_dns, h)    for h in UDP_TARGETS])
    # Take the first probe that actually SUCCEEDS, and conclude failure only
    # when every one has failed or the fence expires.  Waiting on
    # FIRST_COMPLETED and testing whatever finished first is subtly wrong: a
    # fast failure cancels slower probes that were about to succeed, and a
    # healthy link gets scored as a miss.
    l4_ok = False
    deadline = time.monotonic() + LATENCY_FENCE
    pending = set(futures)
    while pending and not l4_ok:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        done, pending = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
        for f in done:
            try:
                if f.result():
                    l4_ok = True
                    break
            except Exception:
                pass
    for p in pending:
        p.cancel()
    if not l4_ok:
        if not _local_resolver_ok(key, ip, ifindex):
            return False
    elif key and _pub_seen.get(key) == ip:
        _local_dns.pop(key, None)
        _pub_fail.pop(key, None)
    # Answering is not the same as carrying data — see _data_plane_ok.
    if not _data_plane_ok(key, ip, ifindex):
        return False
    cpt = _http_captive_check(ip, ifindex, key)
    if key:
        if cpt is False:
            n = _walled.get(key, 0) + 1
            _walled[key] = n
            if n == WALLED_STRIKES:
                log.warning("Web check: %s connects and answers DNS but does not "
                            "deliver web pages (%d checks in a row) – out of data "
                            "or behind a sign-in page; treating it as no internet",
                            key, n)
        else:
            if _walled.get(key, 0) >= WALLED_STRIKES:
                log.info("Web check: %s is delivering web pages again", key)
            _walled.pop(key, None)
    # None: the portal check cannot run on this machine at all.  The link has
    # already proved a path out above, so that stands as the verdict.
    return True if cpt is None else cpt

# ═══════════════════════════════════════════════════════════════
#  SSID RESOLUTION (unchanged)
# ═══════════════════════════════════════════════════════════════
def _adapter_guid(iface_name: str) -> str:
    try:
        buf  = _get_adapters_buf()
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            if addr.contents.FriendlyName == iface_name:
                raw_name = addr.contents.AdapterName
                if raw_name:
                    return raw_name.decode("ascii", errors="ignore").strip().strip("{}").lower()
                break
            addr = addr.contents.Next
    except Exception:
        pass
    return ""

# ── The SSID without Location ──────────────────────────────────────────
#
# Since Windows 11 24H2 the Native Wi-Fi functions that can expose a BSSID are
# gated behind location consent, and WlanQueryInterface with
# wlan_intf_opcode_current_connection is on that list — it returns
# ERROR_ACCESS_DENIED, which is indistinguishable from "not connected" and is
# why the SSID kept coming back empty until the toggle was flipped by hand.
#
# Microsoft's own guidance in that same document names the way out:
#
#   "If your app needs to know the Wi-Fi SSID, then it can use the
#    WlanConnectionProfileDetails.GetConnectedSsid API."
#
# That is a WinRT call on the connection profile rather than on the radio.  It
# reads the SSID the connection manager already holds — no scan, no BSSID, so
# nothing to gate — and it is therefore not on the restricted list.  It also
# never lights the location-in-use icon in the tray.
#
# The profiles are keyed by NetworkAdapterId, which is the same GUID
# GetAdaptersAddresses reports as AdapterName, so one call answers for every
# adapter at once and the result is matched back by GUID rather than by name.
# Network names change when a link connects, disconnects or moves to another
# network — and the radar invalidates this cache at exactly those moments (see
# _invalidate_ssid_caches).  Between them the name cannot change, so the TTL is
# only a backstop.  It used to be 6s, which meant a PowerShell launch every few
# seconds all day: CPU on a machine holding a call, and a steady stream of
# hidden process launches of the kind security software watches for.
_WINRT_SSID_TTL     = 30.0    # backstop refresh
_WINRT_SSID_BACKOFF = 60.0    # refresh once WinRT has proved unusable here
_WINRT_FAIL_LIMIT   = 3
_winrt_ssid_cache: tuple[float, dict[str, str]] = (0.0, {})
_winrt_ssid_lock  = threading.Lock()
_winrt_fails      = [0]

# The result is wrapped in an object with an 'ok' marker rather than emitted as
# a bare array.  An empty array prints nothing at all in PowerShell, which is
# indistinguishable from the script having failed to run — and "no Wi-Fi is
# connected" must not be mistaken for "this machine cannot do WinRT", because
# the second one is worth backing off from and the first one is not.
_WINRT_SSID_PS = (
    "$ErrorActionPreference='SilentlyContinue'; "
    "[void][Windows.Networking.Connectivity.NetworkInformation,"
    "Windows.Networking.Connectivity,ContentType=WindowsRuntime]; "
    "$out = New-Object System.Collections.ArrayList; "
    "foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]"
    "::GetConnectionProfiles()) { "
    "  if (-not $p) { continue } "
    "  $d = $p.WlanConnectionProfileDetails; if (-not $d) { continue } "
    "  $id = ''; $s = ''; "
    "  try { $id = $p.NetworkAdapter.NetworkAdapterId.ToString() } catch {} "
    "  try { $s  = $d.GetConnectedSsid() } catch {} "
    "  if ($id -and $s) { [void]$out.Add([pscustomobject]@{id=$id; ssid=$s}) } } "
    "[pscustomobject]@{ok=1; items=@($out)} | ConvertTo-Json -Compress -Depth 4"
)


def _ssid_map_from_winrt() -> dict[str, str]:
    """{adapter GUID (lower, unbraced) -> SSID} for every connected WLAN profile."""
    global _winrt_ssid_cache
    now = time.monotonic()
    ttl = _WINRT_SSID_BACKOFF if _winrt_fails[0] >= _WINRT_FAIL_LIMIT else _WINRT_SSID_TTL
    with _winrt_ssid_lock:
        ts, cached = _winrt_ssid_cache
    if ts and (now - ts) < ttl:
        return cached

    rows = _ps_json(_WINRT_SSID_PS, timeout=10)
    payload = rows[0] if rows else None
    if not isinstance(payload, dict) or "ok" not in payload:
        _winrt_fails[0] += 1
        if _winrt_fails[0] == _WINRT_FAIL_LIMIT:
            log.warning("GetConnectedSsid is not usable on this machine after "
                        "%d attempts – falling back to the WLAN API, which does "
                        "need location consent", _WINRT_FAIL_LIMIT)
        with _winrt_ssid_lock:
            _winrt_ssid_cache = (now, {})
        return {}

    _winrt_fails[0] = 0
    items = payload.get("items") or []
    if isinstance(items, dict):          # PowerShell collapses a 1-item array
        items = [items]
    result: dict[str, str] = {}
    for row in items:
        if not isinstance(row, dict):
            continue
        guid = (row.get("id") or "").strip().strip("{}").lower()
        ssid = (row.get("ssid") or "").strip()
        if guid and ssid:
            result[guid] = ssid
    with _winrt_ssid_lock:
        _winrt_ssid_cache = (time.monotonic(), result)
    return result


# ── A watcher instead of a poll ─────────────────────────────────────────
# GetConnectedSsid is a WinRT call, and from Python that means PowerShell.
# Launching one every few seconds is expensive, and caching the answer to
# avoid that is what made the name lag: switch from "Home" to "Home-5G" and the
# tile kept the old name for up to half a minute.  So one small PowerShell
# process is started for the whole session, asks Windows every 1.5 seconds,
# and writes a line only when the answer changes (plus a heartbeat every ~30s).
# It exits by itself the moment this process is gone.
#
# Only CONNECTED profiles count.  GetConnectionProfiles returns every network
# Windows has ever saved — on one test machine nine of them, for networks that
# were nowhere near — and only a connectivity level other than None marks the
# one actually in use.
_ssid_watch: dict = {"proc": None, "map": {}, "ts": 0.0, "starts": 0, "next_try": 0.0}
_ssid_watch_lock = threading.Lock()
_SSID_WATCH_FRESH_SECS = 75.0          # heartbeat is ~30s; allow two to go missing
_SSID_WATCH_MAX_STARTS = 6


def _ssid_watch_cmd() -> str:
    return (
        "$ErrorActionPreference='SilentlyContinue'; "
        "[void][Windows.Networking.Connectivity.NetworkInformation,"
        "Windows.Networking.Connectivity,ContentType=WindowsRuntime]; "
        "$last=''; $beat=0; "
        "while ($true) { "
        "if (-not (Get-Process -Id " + str(int(os.getpid())) + " -ErrorAction SilentlyContinue)) { exit } "
        "$out = New-Object System.Collections.ArrayList; "
        "foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) { "
        "if (-not $p) { continue } "
        "$d = $p.WlanConnectionProfileDetails; if (-not $d) { continue } "
        "$lvl = 0; try { $lvl = [int]$p.GetNetworkConnectivityLevel() } catch {} "
        "if ($lvl -le 0) { continue } "
        "$id = ''; $s = ''; "
        "try { $id = $p.NetworkAdapter.NetworkAdapterId.ToString() } catch {} "
        "try { $s = $d.GetConnectedSsid() } catch {} "
        "if ($id -and $s) { [void]$out.Add([pscustomobject]@{id=$id; ssid=$s}) } } "
        "$j = [pscustomobject]@{ok=1; items=@($out)} | ConvertTo-Json -Compress -Depth 4; "
        "$beat++; "
        "if ($j -ne $last -or $beat -ge 20) { "
        "try { [Console]::Out.WriteLine($j); [Console]::Out.Flush() } catch { exit } "
        "$last = $j; $beat = 0 } "
        "Start-Sleep -Milliseconds 1500 }"
    )


def _parse_ssid_payload(payload) -> dict[str, str] | None:
    if not isinstance(payload, dict) or "ok" not in payload:
        return None
    items = payload.get("items") or []
    if isinstance(items, dict):          # PowerShell collapses a 1-item array
        items = [items]
    result: dict[str, str] = {}
    for row in items:
        if not isinstance(row, dict):
            continue
        guid = str(row.get("id") or "").strip().strip("{}").lower()
        ssid = str(row.get("ssid") or "").strip()
        if guid and ssid:
            result[guid] = ssid
    return result


def _ssid_watch_reader(proc) -> None:
    try:
        for raw in iter(proc.stdout.readline, b""):
            try:
                payload = json.loads(raw.decode("utf-8-sig", errors="replace").strip())
            except Exception:
                continue
            m = _parse_ssid_payload(payload)
            if m is None:
                continue
            with _ssid_watch_lock:
                if _ssid_watch["proc"] is proc:
                    _ssid_watch["map"] = m
                    _ssid_watch["ts"] = time.monotonic()
                    _ssid_watch["starts"] = 0          # healthy: reset the backoff
    except Exception as ex:
        log.debug("SSID watcher reader ended: %s", ex)


def _ssid_watch_ensure() -> bool:
    """Start the watcher if it is not running.  False if it cannot be."""
    if stop_event.is_set():
        return False
    with _ssid_watch_lock:
        proc = _ssid_watch["proc"]
        if proc is not None and proc.poll() is None:
            return True
        if _ssid_watch["starts"] >= _SSID_WATCH_MAX_STARTS:
            return False                   # keeps dying here; use the one-shot
        now = time.monotonic()
        if now < _ssid_watch["next_try"]:
            return False
        _ssid_watch["starts"] += 1
        _ssid_watch["next_try"] = now + 5.0 * _ssid_watch["starts"]
        _ssid_watch["map"], _ssid_watch["ts"] = {}, 0.0
        try:
            proc = subprocess.Popen(_ps_argv(_ssid_watch_cmd()),
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL,
                                    creationflags=_CREATE_NO_WINDOW)
        except OSError as ex:
            log.debug("SSID watcher could not start: %s", ex)
            return False
        _ssid_watch["proc"] = proc
    threading.Thread(target=_ssid_watch_reader, args=(proc,), name="ssid_watch",
                     daemon=True).start()
    log.debug("SSID watcher started (pid %d)", proc.pid)
    return True


def _ssid_watch_map() -> dict[str, str] | None:
    """The watcher's latest {adapter GUID -> SSID}, or None if it has no
    current answer (not started yet, or gone quiet)."""
    if not _ssid_watch_ensure():
        return None
    with _ssid_watch_lock:
        ts = _ssid_watch["ts"]
        if ts and time.monotonic() - ts < _SSID_WATCH_FRESH_SECS:
            return dict(_ssid_watch["map"])
    return None


def _stop_ssid_watch() -> None:
    with _ssid_watch_lock:
        proc, _ssid_watch["proc"] = _ssid_watch["proc"], None
    if proc is not None:
        try:
            if proc.poll() is None:
                proc.terminate()
        except Exception:
            pass


def _winrt_ssid_map() -> dict[str, str] | None:
    """Connected Wi-Fi SSIDs from Windows' connection manager, no Location
    needed.  None when Windows cannot be asked right now."""
    watched = _ssid_watch_map()
    if watched is not None:
        return watched
    with _ssid_watch_lock:
        watcher_alive = (_ssid_watch["proc"] is not None
                         and _ssid_watch["proc"].poll() is None)
    if watcher_alive:
        return None                # starting up; its first answer is moments away
    m = _ssid_map_from_winrt()     # the watcher cannot run here: one-shot, cached
    return m if _winrt_fails[0] == 0 else None


def _wifi_identity(iface_name: str) -> tuple[str, str, bool]:
    """(SSID, band, authoritative) for a wireless adapter.

    Never a guess.  The driver's own answer first when Windows allows it (it is
    instant and includes the band); otherwise Windows' connection manager,
    which gives the exact name without Location but not the band.  If neither
    can answer, ("", "", False) — the tile then says "Wi-Fi" rather than show
    the name of some other network.  `authoritative` is True when Windows did
    answer, so an empty SSID really means "not associated".
    """
    guid = _adapter_guid(iface_name)
    if not guid:
        return "", "", False
    w = _wlan_details(guid)
    if w is not None:
        return w[0], (w[1] or (_wlan_channel_band(guid) if w[0] else "")), True
    m = _winrt_ssid_map()
    if m is not None:
        ssid = m.get(guid.strip().strip("{}").lower(), "")
        return ssid, (_wlan_channel_band(guid) if ssid else ""), True
    return "", "", False


_WLAN_INTF_OPCODE_CHANNEL_NUMBER = 8
_WLAN_INTF_OPCODE_REALTIME_QUALITY = 19


def _wlan_channel_band(adapter_guid_str: str) -> str:
    """'2.4 GHz' / '5 GHz' from the channel the card is on — without Location.

    Windows refuses the network name and the access-point list to a desktop
    program unless Location is on, but it still answers "which channel is this
    card tuned to".  The channel is enough to tell the two broadcasts of one
    router apart: 1-14 is 2.4 GHz, 32 and up is 5 GHz.  A 6 GHz network reuses
    those channel numbers, so on Windows 11 24H2+ the exact frequency is read
    instead (below) and the channel is only the fallback for older builds.
    """
    if _wlanapi is None or not adapter_guid_str:
        return ""
    guid = _parse_guid_str(adapter_guid_str)
    if guid is None:
        return ""
    handle = ctypes.c_void_p()
    ver = ctypes.c_ulong(0)
    try:
        if _wlanapi.WlanOpenHandle(_WLAN_API_VERSION, None, ctypes.byref(ver),
                                   ctypes.byref(handle)) != 0:
            return ""
    except Exception:
        return ""
    try:
        # First choice, Windows 11 24H2 and later: the live connection report.
        # It gives the exact centre frequency of every link in MHz — so 6 GHz
        # is named correctly, and a Wi-Fi 7 connection running on two bands at
        # once (MLO) shows both.  Also answered without Location.
        #   header: phy, quality, rx, tx, isMLO, numLinks   (6 x 4 bytes)
        #   link:   id(+pad), frequencyMHz, bandwidth, rssi, rate set (272 bytes)
        size = ctypes.c_ulong(0)
        data = ctypes.c_void_p()
        vtype = ctypes.c_uint(0)
        ret = _wlanapi.WlanQueryInterface(handle, ctypes.byref(guid),
                                          _WLAN_INTF_OPCODE_REALTIME_QUALITY, None,
                                          ctypes.byref(size), ctypes.byref(data),
                                          ctypes.byref(vtype))
        if ret == 0 and data:
            try:
                raw = ctypes.string_at(data, int(size.value)) if size.value >= 32 else b""
            finally:
                _wlanapi.WlanFreeMemory(data)
            bands: list[str] = []
            if raw:
                links = int.from_bytes(raw[20:24], "little")
                for i in range(max(1, min(links, 4))):
                    off = 24 + 272 * i + 4
                    if off + 4 > len(raw):
                        break
                    b = _band_of(int.from_bytes(raw[off:off + 4], "little") * 1000)
                    if b and b not in bands:
                        bands.append(b)
            if bands:
                return " + ".join(sorted(bands, key=lambda s: float(s.split()[0])))

        # Older Windows: the channel number alone.
        size = ctypes.c_ulong(0)
        data = ctypes.c_void_p()
        vtype = ctypes.c_uint(0)
        ret = _wlanapi.WlanQueryInterface(handle, ctypes.byref(guid),
                                          _WLAN_INTF_OPCODE_CHANNEL_NUMBER, None,
                                          ctypes.byref(size), ctypes.byref(data),
                                          ctypes.byref(vtype))
        if ret != 0 or not data or size.value < 4:
            return ""
        try:
            ch = int(ctypes.cast(data, ctypes.POINTER(ctypes.c_ulong)).contents.value)
        finally:
            _wlanapi.WlanFreeMemory(data)
        if 1 <= ch <= 14:
            return "2.4 GHz"
        if 32 <= ch <= 177:
            return "5 GHz"
        return ""
    except Exception as ex:
        log.debug("WLAN channel query failed for %s: %s", adapter_guid_str, ex)
        return ""
    finally:
        try:
            _wlanapi.WlanCloseHandle(handle, None)
        except Exception:
            pass


def _ssid_from_winrt(adapter_guid_str: str) -> str:
    if not adapter_guid_str:
        return ""
    try:
        return _ssid_map_from_winrt().get(adapter_guid_str.strip().strip("{}").lower(), "")
    except Exception as ex:
        log.debug("GetConnectedSsid lookup failed: %s", ex)
        return ""


def _ssid_from_wlan(adapter_guid_str: str) -> str:
    if _wlanapi is None or not adapter_guid_str:
        return ""
    guid = _parse_guid_str(adapter_guid_str)
    if guid is None:
        return ""
    client_handle      = ctypes.c_void_p()
    negotiated_version = ctypes.c_ulong(0)
    if _wlanapi.WlanOpenHandle(
        _WLAN_API_VERSION, None,
        ctypes.byref(negotiated_version),
        ctypes.byref(client_handle),
    ) != 0:
        return ""
    try:
        data_size         = ctypes.c_ulong(0)
        data_ptr          = ctypes.c_void_p()
        opcode_value_type = ctypes.c_uint(0)
        ret = _wlanapi.WlanQueryInterface(
            client_handle,
            ctypes.byref(guid),
            _WLAN_INTF_OPCODE_CURRENT_CONNECTION,
            None,
            ctypes.byref(data_size),
            ctypes.byref(data_ptr),
            ctypes.byref(opcode_value_type),
        )
        if ret != 0 or not data_ptr:
            return ""
        try:
            conn_attrs = ctypes.cast(data_ptr, ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
            if conn_attrs.isState != _WLAN_INTERFACE_STATE_CONNECTED:
                return ""
            ssid_len = conn_attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength
            if ssid_len <= 0 or ssid_len > 32:
                return ""
            ssid_bytes = bytes(conn_attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[:ssid_len])
            result = ssid_bytes.decode("utf-8", errors="replace").strip()
            log.debug("WLAN API returned SSID for %s: %s", adapter_guid_str, result)
            return result
        finally:
            _wlanapi.WlanFreeMemory(data_ptr)
    except Exception as ex:
        log.debug("WLAN query failed for GUID %s: %s", adapter_guid_str, ex)
        return ""
    finally:
        try: _wlanapi.WlanCloseHandle(client_handle, None)
        except Exception: pass

_ERROR_ACCESS_DENIED_WLAN = 5
_ERROR_INVALID_STATE_WLAN = 5023


def _band_of(khz: int) -> str:
    """'2.4 GHz' / '5 GHz' / '6 GHz' from a channel centre frequency in kHz."""
    if 2_400_000 <= khz <= 2_500_000:
        return "2.4 GHz"
    if 4_900_000 <= khz < 5_925_000:
        return "5 GHz"
    if 5_925_000 <= khz <= 7_125_000:
        return "6 GHz"
    return ""


def _wlan_band(handle, guid: GUID, bssid: bytes) -> str:
    """Band of the access point we are associated with, or '' if unknown."""
    if not _WLAN_BSS_API:
        return ""
    lst = ctypes.POINTER(WLAN_BSS_LIST)()
    try:
        if _wlanapi.WlanGetNetworkBssList(handle, ctypes.byref(guid), None, 3, 0, None,
                                          ctypes.byref(lst)) != 0 or not lst:
            return ""
        n = int(lst.contents.dwNumberOfItems)
        need = 8 + n * ctypes.sizeof(WLAN_BSS_ENTRY)
        if n <= 0 or int(lst.contents.dwTotalSize) < need:
            return ""              # layout disagrees with ours: trust nothing
        entries = ctypes.cast(ctypes.byref(lst.contents.wlanBssEntries),
                              ctypes.POINTER(WLAN_BSS_ENTRY * n)).contents
        for e in entries:
            if bytes(e.dot11Bssid) == bssid:
                return _band_of(int(e.ulChCenterFrequency))
    except Exception as ex:
        log.debug("BSS list read failed: %s", ex)
    finally:
        if lst:
            try:
                _wlanapi.WlanFreeMemory(lst)
            except Exception:
                pass
    return ""


def _wlan_details(adapter_guid_str: str) -> tuple[str, str] | None:
    """(SSID, band) straight from the Wi-Fi driver — or None when Windows will
    not say, which on Windows 11 24H2 and later means Location is off.

    ("", "") means Windows answered: this card is not associated right now.
    Instant (no process launched), so it is asked on every scan.
    """
    if _wlanapi is None or not adapter_guid_str:
        return None
    guid = _parse_guid_str(adapter_guid_str)
    if guid is None:
        return None
    handle = ctypes.c_void_p()
    ver = ctypes.c_ulong(0)
    if _wlanapi.WlanOpenHandle(_WLAN_API_VERSION, None, ctypes.byref(ver),
                               ctypes.byref(handle)) != 0:
        return None
    try:
        size = ctypes.c_ulong(0)
        data = ctypes.c_void_p()
        vtype = ctypes.c_uint(0)
        ret = _wlanapi.WlanQueryInterface(handle, ctypes.byref(guid),
                                          _WLAN_INTF_OPCODE_CURRENT_CONNECTION, None,
                                          ctypes.byref(size), ctypes.byref(data),
                                          ctypes.byref(vtype))
        if ret == _ERROR_INVALID_STATE_WLAN:
            return ("", "")
        if ret != 0 or not data:
            return None            # ACCESS_DENIED (Location off) or a failure
        try:
            ca = ctypes.cast(data, ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
            if ca.isState != _WLAN_INTERFACE_STATE_CONNECTED:
                return ("", "")
            aa = ca.wlanAssociationAttributes
            n = int(aa.dot11Ssid.uSSIDLength)
            if not 0 < n <= 32:
                return ("", "")
            ssid = bytes(aa.dot11Ssid.ucSSID[:n]).decode("utf-8", errors="replace").strip()
            bssid = bytes(aa.dot11Bssid)
        finally:
            _wlanapi.WlanFreeMemory(data)
        return ssid, _wlan_band(handle, guid, bssid)
    except Exception as ex:
        log.debug("WLAN details failed for %s: %s", adapter_guid_str, ex)
        return None
    finally:
        try:
            _wlanapi.WlanCloseHandle(handle, None)
        except Exception:
            pass


# Resolving a wired connection's network name has no API equivalent, so it is
# done by launching PowerShell — comfortably the most expensive recurring thing
# the tool does, and it was happening every few seconds.  Network names change
# on the order of minutes at most, so the answer is held briefly.
_NLA_CACHE_TTL = 30.0
_nla_cache: dict = {}
_nla_lock = threading.Lock()


def _invalidate_ssid_caches() -> None:
    """Forget every cached network name — a link just connected, dropped or
    changed address, so the next scan must ask Windows again."""
    global _winrt_ssid_cache
    with _winrt_ssid_lock:
        _winrt_ssid_cache = (0.0, {})
    with _nla_lock:
        _nla_cache.clear()


def _ssid_from_nla(interface_index: int) -> str:
    if not interface_index:
        return ""
    now = time.monotonic()
    with _nla_lock:
        hit = _nla_cache.get(interface_index)
    if hit and (now - hit[0]) < _NLA_CACHE_TTL:
        return hit[1]
    result = _ssid_from_nla_uncached(interface_index)
    with _nla_lock:
        _nla_cache[interface_index] = (time.monotonic(), result)
    return result


def _ssid_from_nla_uncached(interface_index: int) -> str:
    if not interface_index:
        return ""
    try:
        ps = (
            f"$p = Get-NetConnectionProfile -InterfaceIndex {int(interface_index)} "
            f"-ErrorAction SilentlyContinue; "
            f"if ($p) {{ Write-Output ([string]@($p)[0].Name) }}"
        )
        r = subprocess.run(_ps_argv(ps), capture_output=True,
                           creationflags=_CREATE_NO_WINDOW, timeout=4)
        name = (r.stdout or b"").decode("utf-8-sig", errors="replace").strip()
        if name and name.lower() not in ("identifying...", "unidentified network"):
            return name
    except Exception as ex:
        log.debug("NLA lookup idx=%d: %s", interface_index, ex)
    return ""

def _ssid_from_dns_suffix(iface_name: str) -> str:
    try:
        buf  = _get_adapters_buf()
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            if addr.contents.FriendlyName == iface_name:
                suffix = addr.contents.DnsSuffix
                if suffix and suffix.strip():
                    return suffix.strip()
                break
            addr = addr.contents.Next
    except Exception:
        pass
    return ""

def get_ssid(iface_name: str, interface_index: int = 0) -> str:
    """Network name for one adapter.

    Wireless: the exact SSID or nothing (see _wifi_identity).  The Network
    Location Awareness name is NOT a fallback for Wi-Fi any more — it is the
    name of a Windows network *profile* ("Home 2", "Sam’s iPhone (2)"), not
    of the network you are on, and offering it as the SSID is the guess that
    showed the wrong name.  Wired: the NLA name is all there is, and is used.
    """
    if _is_wifi_adapter(iface_name):
        return _wifi_identity(iface_name)[0]
    name = _ssid_from_nla(interface_index)
    if name:
        log.debug("SSID for %s: '%s' (via NLA)", iface_name, name)
        return name
    suffix = _ssid_from_dns_suffix(iface_name)
    if suffix:
        log.debug("SSID for %s: '%s' (via DnsSuffix)", iface_name, suffix)
        return suffix
    return ""

_same_ssid_warned = 0.0
_ssid_blind_logged = [False]


def _scan_all_ssids_logged(indices: dict[str, int]) -> None:
    """_scan_all_ssids for the thread pool.  A future nobody waits on keeps
    its exception to itself, so a failure here used to vanish without a line in
    the log — the network names just quietly stopped updating."""
    try:
        _scan_all_ssids(indices)
    except Exception as ex:
        log.error("SSID scan failed: %s", ex, exc_info=True)


def _scan_all_ssids(indices: dict[str, int]) -> None:
    iface_map = [
        (WIFI_NAME, "wifi", indices.get("wifi", 0)),
        (ETH_NAME,  "eth",  indices.get("eth",  0)),
        (USB_NAME,  "usb",  indices.get("usb",  0)),
    ]
    results: dict[str, tuple[str, str]] = {}
    cleared: list[str] = []
    blind_wifi: list[str] = []
    no_band_wifi: list[str] = []
    for iface_name, state_key, idx in iface_map:
        if not idx:
            continue
        if _is_wifi_adapter(iface_name):
            ssid, band, known = _wifi_identity(iface_name)
            if ssid:
                results[state_key] = (ssid, band)
                if not band:
                    no_band_wifi.append(iface_name)
            elif known:
                cleared.append(state_key)     # Windows says: not on a network
            else:
                blind_wifi.append(iface_name)
        else:
            name = get_ssid(iface_name, idx)
            if name:
                results[state_key] = (name, "")

    # A wireless card that is up and carrying an address but will not tell us
    # its network is the one case where location consent still buys something.
    #
    # And even then only with the user's say-so.  Switching a privacy setting
    # on — machine-wide, through the HKLM consent store — is not something a
    # network tool should do on its own initiative: it is the user's decision,
    # it is exactly the kind of registry write antivirus heuristics flag, and
    # it is rarely needed, because GetConnectedSsid reads the name without
    # Location at all.  Off by default; "allow_location": true (or the older
    # "allow_location_fallback") in this
    # machine's section of sparenet_settings.json turns it on.
    #
    # With the opt-in, Location is also what reveals the BAND — the only way to
    # tell two broadcasts of the same name apart (2.4 vs 5 GHz) — so it is
    # switched on for that too, not only when the name itself is missing.
    _cfg_now = _load_cfg()
    allowed = (_cfg_now.get("allow_location") is True
               or _cfg_now.get("allow_location_fallback") is True)
    if (blind_wifi or no_band_wifi) and allowed and not _location_attempted:
        log.info("Wi-Fi details for %s need Location – switching it on as allowed "
                 "in config (restored on exit)", ", ".join(blind_wifi or no_band_wifi))
        ensure_location_on_startup(reason="Wi-Fi name/band")
        if _location_prev:
            # The deadman was armed before this change existed.  Re-arm it so
            # that a crash from here on still puts location back as it was.
            _plant_deadman(reason="location changed")
    elif blind_wifi and not allowed and not _ssid_blind_logged[0]:
        _ssid_blind_logged[0] = True
        log.info("Network name for %s is not available right now – the tile will "
                 "say 'Wi-Fi' rather than guess.  (To let the tool switch Location "
                 "on for Wi-Fi details, add \"allow_location\": true to this "
                 "machine's section of %s.)", ", ".join(blind_wifi),
                 os.path.basename(_CFG_PATH))

    if cleared:
        with state_lock:
            for state_key in cleared:
                if state.get(f"{state_key}_ssid"):
                    log.info("SSID %s -> (not associated)", state_key)
                state[f"{state_key}_ssid"] = ""
                state[f"{state_key}_band"] = ""

    if results:
        changed = []
        with state_lock:
            for state_key, (name, band) in results.items():
                if (state.get(f"{state_key}_ssid"), state.get(f"{state_key}_band", "")) != (name, band):
                    changed.append((state_key, name, band))
                state[f"{state_key}_ssid"] = name
                state[f"{state_key}_band"] = band
                if state_key in ("wifi", "usb") and name:
                    state[f"{state_key}_last_ssid"] = name
            wifi_ssid, usb_ssid = state["wifi_ssid"], state["usb_ssid"]
        for state_key, name, band in changed:
            log.info("SSID %s -> '%s'%s", state_key, name, f" ({band})" if band else "")

        # The dongle exists to be on a DIFFERENT network.  Remember the last
        # SSID where that was true and treat it as its home, so a brief drop does
        # not let auto-reconnect drag it onto the built-in card's network and
        # silently collapse three paths into two.
        if usb_ssid and usb_ssid != wifi_ssid:
            def _pin(c: dict) -> None:
                prefs = c.get("preferred_ssid")
                if not isinstance(prefs, dict):     # absent, or a hand-edited file
                    prefs = {}
                prefs["usb"] = usb_ssid
                c["preferred_ssid"] = prefs
            cur = _load_cfg().get("preferred_ssid")
            if not isinstance(cur, dict) or cur.get("usb") != usb_ssid:
                _cfg_update(_pin)
                log.info("Dongle home network pinned: '%s'", usb_ssid)
        elif usb_ssid and usb_ssid == wifi_ssid:
            global _same_ssid_warned
            if time.monotonic() - _same_ssid_warned > 120:
                _same_ssid_warned = time.monotonic()
                log.warning("Both wireless adapters are on '%s' – there is no "
                            "redundancy while this is true", wifi_ssid)

# ═══════════════════════════════════════════════════════════════
#  SPEED THREAD (unchanged)
# ═══════════════════════════════════════════════════════════════
_luid_clash: list = [0]


def speed_thread() -> None:
    last_v:    dict[int, tuple[int, int]] = {}
    windows:   dict[int, dict]            = {}
    last_move: dict[int, float]           = {}   # when the counter last moved
    refresh:   dict[int, float]           = {}   # learned counter update period
    last_change: dict[int, float]         = {}   # when the counter last changed
    idle:      dict[int, bool]            = {}   # was the link confirmed quiet?
    while not stop_event.is_set():
        try:
            time.sleep(POLL_IV)
            with state_lock:
                luids = {"wifi": state["wifi_luid"],
                         "eth":  state["eth_luid"],
                         "usb":  state["usb_luid"]}
            active_luids = {v for v in luids.values() if v}
            for stale in set(last_v) - active_luids: del last_v[stale]
            for stale in set(windows) - active_luids: del windows[stale]
            for stale in set(last_move) - active_luids: del last_move[stale]
            for stale in set(refresh) - active_luids: del refresh[stale]
            for stale in set(last_change) - active_luids: del last_change[stale]
            for stale in set(idle) - active_luids: del idle[stale]
            updates = {}
            seen: dict[int, tuple[float, float]] = {}
            for key, luid in luids.items():
                if not luid:
                    continue
                if luid in seen:
                    # Two roles have resolved to one physical adapter.  Reading
                    # its counter a second time in the same pass would hand the
                    # first role the whole delta and the second a flat zero,
                    # which is exactly what one link's traffic appearing split
                    # across two tiles looks like.  Report the one true figure
                    # under both names instead, and say so, once.
                    updates[key] = seen[luid]
                    if _luid_clash[0] != luid:
                        _luid_clash[0] = luid
                        log.warning("Adapter roles collide: more than one role "
                                    "maps to luid=%d, so '%s' is reporting the "
                                    "same counters as another tile.  Check the "
                                    "role assignment in sparenet_settings.json.",
                                    luid, key)
                    continue
                if luid not in windows:
                    windows[luid] = {"d": deque(maxlen=SPEED_WINDOW),
                                     "u": deque(maxlen=SPEED_WINDOW)}
                w_d, w_u = windows[luid]["d"], windows[luid]["u"]

                def _mean(w_d=w_d, w_u=w_u) -> tuple[float, float]:
                    return (sum(w_d) / len(w_d) if w_d else 0.0,
                            sum(w_u) / len(w_u) if w_u else 0.0)

                # The clock is read next to the counter, per adapter.  One
                # duration shared across the whole pass was wrong by however
                # long the loop took to reach each adapter, and GetIfEntry2 on
                # a sleeping tether can cost tens of milliseconds by itself —
                # landing as a percentage error on the slowest link, the one
                # whose reading is already hardest to trust.
                t_now                  = time.perf_counter()
                rx, tx, rx_bps, tx_bps = get_traffic(luid)
                if luid not in last_v:
                    # Anchor the clock the first time an adapter is seen.  
                    # Without this the first real delta is divided by a default
                    # interval rather than a measured one.
                    last_v[luid]     = (rx, tx)
                    last_move[luid]  = t_now
                    continue
                prev_rx, prev_tx = last_v[luid]
                last_v[luid]     = (rx, tx)
                dr, du           = rx - prev_rx, tx - prev_tx
                dur              = t_now - last_move.get(luid, t_now)
                if dr < 0 or du < 0 or dr > 1_250_000_000 or du > 1_250_000_000:
                    last_move[luid] = t_now      # counter reset; restart timing
                    last_change.pop(luid, None)
                    refresh.pop(luid, None)
                    idle[luid] = False
                    continue

                if dr == 0 and du == 0:
                    # How long THIS counter usually goes between updates,
                    # learned rather than assumed, because the answer is a
                    # property of the driver and differs by an order of
                    # magnitude across the three links.  A prompt counter means
                    # a zero delta really is an idle link and should read zero
                    # at once; a lazy one means the counter is merely stale, and
                    # publishing a zero would invent an idle moment that never
                    # happened.  Assuming either globally is what makes the
                    # reading wrong on half the hardware.
                    hold = min(max(refresh.get(luid, POLL_IV) * 1.8,
                                   POLL_IV * 1.4), STALL_MAX)
                    if dur < hold:
                        if w_d:
                            updates[key] = _mean()
                            seen[luid]   = updates[key]
                        continue
                    last_move[luid] = t_now
                    idle[luid]      = True
                    d_mbps = u_mbps = 0.0
                else:
                    # Learn the driver's update period from the interval between
                    # counter MOVEMENTS, and keep learning it even on the
                    # samples that are not published — an earlier version only
                    # learned on published samples, which on a lazy counter
                    # meant it never learned at all and the estimate stayed
                    # pinned at the 250ms default for ever.
                    #
                    # A decaying minimum rather than an average: under sustained
                    # traffic every gap is one update period, so the minimum is
                    # the answer, while a gap spanning an idle spell is
                    # arbitrarily long and would drag an average upward for as
                    # long as the link stayed quiet.  The 10% creep lets the
                    # estimate rise again if the hardware genuinely slows down.
                    chg = t_now - last_change[luid] if luid in last_change else None
                    last_change[luid] = t_now
                    if chg and chg > 0:
                        prev = refresh.get(luid)
                        refresh[luid] = chg if prev is None else min(chg, prev * 1.10)

                    if idle.get(luid):
                        idle[luid] = False
                        known = refresh.get(luid)
                        if not known:
                            # First movement after an idle spell, and we do not
                            # yet know this counter's period.  The delta covers
                            # one update of the driver's choosing, but the clock
                            # was last set when we gave up waiting, so the
                            # interval we can measure is shorter than the one
                            # the bytes actually arrived over.  Dividing by it
                            # reported several times the true rate — a 4x
                            # overread on a 1s tether, landing on the exact
                            # sample a user watches when they start a transfer,
                            # and feeding the leak detector a phantom.  There is
                            # no way to recover the true interval, so this
                            # sample primes the clock and is not published.
                            last_move[luid] = t_now
                            continue
                        # Period known from an earlier transfer, so the delta
                        # can be divided by the interval it genuinely covers.
                        gap = known
                    else:
                        gap = dur if dur > 0 else POLL_IV
                    last_move[luid] = t_now
                    d_mbps = (dr * 8 / 1e6 / gap) * OVERHEAD
                    u_mbps = (du * 8 / 1e6 / gap) * OVERHEAD

                # Hard ceiling at the negotiated link speed.  Nothing arrives
                # faster than the wire runs, so a figure above it is a timing
                # artefact by definition.  Clamping is safer than discarding: a
                # dropped sample leaves the previous reading on screen, a
                # clamped one is at least the right order of magnitude and
                # still trips the step detector below.
                if rx_bps and rx_bps < 10 ** 13:
                    d_mbps = min(d_mbps, rx_bps / 1e6 * OVERHEAD)
                if tx_bps and tx_bps < 10 ** 13:
                    u_mbps = min(u_mbps, tx_bps / 1e6 * OVERHEAD)
                for win, val in ((w_d, d_mbps), (w_u, u_mbps)):
                    if win:
                        avg    = sum(win) / len(win)
                        hi, lo = max(avg, val), min(avg, val)
                        if hi > STEP_FLOOR and hi > lo * STEP_RATIO:
                            # A step, not noise.  Averaging across it is what
                            # produced a number belonging to neither the old
                            # rate nor the new one for two full seconds.
                            win.clear()
                    win.append(val)
                updates[key] = _mean()
                seen[luid]   = updates[key]
            if updates:
                with state_lock:
                    for key, (d, u) in updates.items():
                        state[f"{key}_dl"] = d
                        state[f"{key}_ul"] = u
                _check_for_leak(updates)
        except Exception as ex:
            log.error("speed_thread error: %s", ex)
            time.sleep(1)


# ── Leak detection ──────────────────────────────────────────────────────
# The counters never lie: if a standby link is moving real traffic while the
# active one is idle, then Windows is routing through the standby no matter
# what the metrics say.  Rather than trust that the pin held, measure it.
LEAK_MBPS         = 1.5    # a standby above this is doing more than housekeeping
LEAK_ACTIVE_MBPS  = 0.3    # ...and the active link is doing essentially nothing
LEAK_STRIKES      = 4      # ~1s of agreement before acting, so a blip is ignored
LEAK_DRAIN_SECS   = 20.0   # grace after a switch for old connections to finish
LEAK_FIX_COOLDOWN = 30.0   # never re-force more often than this
# How long the "those are just old connections draining" explanation is allowed
# to stand.  Draining decays: a finishing download tails off within seconds.
# Traffic that is still flowing steadily on a standby half a minute later is
# not draining, whatever the route table says, and continuing to excuse it is
# how a whole speed test ends up running over the wrong adapter.
LEAK_DRAIN_PATIENCE = 25.0

_leak_strikes  = {"wifi": 0, "eth": 0, "usb": 0}
_drain_since   = {"wifi": 0.0, "eth": 0.0, "usb": 0.0}
_drain_logged  = {"wifi": 0.0, "eth": 0.0, "usb": 0.0}
_last_leak_fix = [0.0]


def _check_for_leak(updates: dict) -> None:
    """Catch a standby adapter carrying the traffic and put the route back.

    Traffic on a standby is NOT on its own evidence of anything wrong.  A TCP
    connection cannot change interface once it is open, so after every switch
    the previous link keeps carrying its established connections until they
    finish — a download or a speed test in progress stays exactly where it
    started, by design, and there is nothing to fix.

    The distinguishing question is not "who is moving bytes" but "who owns the
    route".  If the target owns 0.0.0.0/0 then routing is correct and the
    standby's traffic is old connections draining; forcing a switch there
    achieves nothing and adds churn — which, by re-running source selection
    partway through a speed test, is itself a good way to end up with one test
    split across two adapters.  So the route table is consulted first, and
    action is taken only when it genuinely disagrees.
    """
    with state_lock:
        target   = state["active_target"]
        applying = state["route_applying"]
        target_key   = _key_for_name(target) or ""
        target_luid  = state.get(f"{target_key}_luid", 0) if target_key else 0
        target_idx   = state.get(f"{target_key}_idx", 0) if target_key else 0
        owner_idx    = state.get("route_owner_idx", 0)
        switched_ago = time.monotonic() - state.get("last_switch_ts", 0.0)
        ops = {k: state.get(f"{k}_op", 0) for k in ("wifi", "eth", "usb")}
    if applying or not target_key or stop_event.is_set():
        return

    # Give established connections a fair chance to drain before calling
    # anything a leak.
    if switched_ago < LEAK_DRAIN_SECS:
        for k in _leak_strikes:
            _leak_strikes[k] = 0
            _drain_since[k]  = 0.0
        return

    now = time.monotonic()
    active_rate = sum(updates.get(target_key, (0.0, 0.0)))
    for key, (dl, ul) in updates.items():
        if key == target_key or ops.get(key) != 1:
            _leak_strikes[key] = 0
            _drain_since[key]  = 0.0
            continue
        rate = dl + ul
        if rate >= LEAK_MBPS and active_rate <= LEAK_ACTIVE_MBPS:
            _leak_strikes[key] += 1
        else:
            _leak_strikes[key] = 0
            _drain_since[key]  = 0.0

        if _leak_strikes[key] < LEAK_STRIKES:
            continue
        _leak_strikes[key] = 0

        # Route where it should be?  Then this is most likely drain rather than
        # theft — but only for as long as drain is a believable story.  It is
        # given LEAK_DRAIN_PATIENCE to prove itself by tailing off; traffic
        # still running steadily after that is re-pinned regardless of what the
        # route table claims, because the alternative is what used to happen:
        # the excuse repeating once a second for minutes while every byte left
        # over the wrong adapter.
        if target_idx and owner_idx == target_idx:
            if not _drain_since[key]:
                _drain_since[key] = now
            held = now - _drain_since[key]
            if held < LEAK_DRAIN_PATIENCE:
                if now - _drain_logged[key] >= 5.0:   # do not flood the log
                    _drain_logged[key] = now
                    log.info("Standby '%s' is carrying %.1f Mb/s while '%s' owns "
                             "the default route – treating as connections "
                             "draining (%.0fs of %.0fs grace used).",
                             key, rate, target_key, held, LEAK_DRAIN_PATIENCE)
                continue
            log.warning("Standby '%s' has carried %.1f Mb/s for %.0fs while the "
                        "active link '%s' managed %.1f Mb/s and still shows as "
                        "route owner (ifindex=%d).  Draining traffic decays; "
                        "this has not.  Re-pinning.",
                        key, rate, held, target_key, active_rate, owner_idx)
            _drain_since[key] = 0.0
        else:
            _drain_since[key] = 0.0

        if now - _last_leak_fix[0] < LEAK_FIX_COOLDOWN:
            return                      # already dealt with; do not thrash
        _last_leak_fix[0] = now
        if owner_idx == target_idx:
            log.warning("LEAK: standby '%s' is carrying %.1f Mb/s and the active "
                        "link '%s' is at %.1f Mb/s, even though ifindex=%d does "
                        "hold the default route.  The route table and the byte "
                        "counters disagree; the counters win.  Re-pinning.",
                        key, rate, target_key, active_rate, target_idx)
        else:
            log.warning("LEAK: standby '%s' is carrying %.1f Mb/s, the active link "
                        "'%s' is at %.1f Mb/s, and ifindex=%d owns the route instead "
                        "of ifindex=%d.  Re-pinning.",
                        key, rate, target_key, active_rate, owner_idx, target_idx)
        if target_luid:
            _pin_default_route_metrics(target_luid)
        _flush_destination_cache()
        _apply_route_async(target, force=True, reason="leak detected")
        return

# ═══════════════════════════════════════════════════════════════
#  RADAR THREAD (unchanged)
# ═══════════════════════════════════════════════════════════════
# A radar pass takes at most ~11s even when every probe times out.  A gap far
# beyond that between two passes means the machine was asleep: GetTickCount64,
# which backs time.monotonic on Windows, keeps counting through sleep.
RESUME_GAP_SECS   = 30.0
# After a resume, drops are not held against a link for this long.  Adapters
# reassociate at their own pace and none of them has failed anybody.
RESUME_GRACE_SECS = 45.0


def _note_resume(gap: float) -> None:
    """Treat waking from sleep like a fresh launch.  Caller holds state_lock.

    Without this every link went down across the sleep, each one was marked as
    having failed, and the primary Wi-Fi came back to a three-minute
    re-qualification after every lid-close — the tool penalising the laptop
    for being suspended.
    """
    now = time.monotonic()
    log.info("System resumed after %.0fs asleep – link records reset; "
             "re-qualifying from scratch", gap)
    for key in ("wifi", "eth", "usb"):
        _reset_link_state(key, forget_failures=True)
    _escaped_from.clear()
    state["resume_grace_until"] = now + RESUME_GRACE_SECS
    state["last_switch_ts"]     = now      # the sentinel settles first
    state["radar_passes"]       = 0        # ...on data taken after the wake


_quality_pref_logged: list = [None, 0.0]     # (preferred, best), when

# ── Resting a healthy standby ──────────────────────────────────────────
# Every full check costs a couple of kilobytes, and at two a second that came
# to about 7 MB an hour on EACH idle link — measured — which on a phone kept in
# reserve is 160 MB a day of mobile data spent proving the phone still works.
# A standby that is qualified, clean and steady is therefore checked every
# STANDBY_PROBE_SECS instead.  The link carrying traffic is always checked at
# the full rate, and so is every standby the moment anything is in doubt: one
# failed check, a link under audition, the active link wobbling (the sentinel
# sets _radar_wake_until on its first missed probe), or a switch.  And the
# sentinel asks a standby one last direct question before escaping to it.
STANDBY_PROBE_SECS = 5.0
STANDBY_WAKE_SECS  = 20.0
_last_full_probe: dict[str, float] = {}
_radar_wake_until = [0.0]

# ── Phone data saver ───────────────────────────────────────────────────
# Resting a standby (above) does nothing for the phone once it IS the line in
# use: the radar then checked it twice a second and the sentinel three small
# probes every 0.35s, which together cost roughly 10 MB an hour of the user's
# mobile data just to prove the phone still worked.  On a tethered phone that
# is carrying traffic:
#   * the radar's full check runs every ACTIVE_METERED_PROBE_SECS instead of
#     every half second, while the line is qualified, clean and steady.  Not
#     slower than that: the call-quality figures (PING_WINDOW samples) come
#     from these checks, and a longer gap would stretch the window they cover
#     and slow down noticing a line that has turned poor for calls;
#   * the sentinel treats the user's own incoming traffic as the proof it was
#     looking for, and only sends probes when that traffic stops (or at least
#     every SAVER_MAX_PROOF_SECS).  A line that dies stops delivering bytes at
#     once, so the probing resumes within one interval and failover speed is
#     unchanged.
# Any doubt at all — one missed probe, a switch, a degraded or re-qualifying
# line — puts both back on the full rate.  Off with "phone_data_saver": false.
ACTIVE_METERED_PROBE_SECS = 1.0
SAVER_MIN_RX_BYTES        = 8_000     # per sentinel interval, ~23 KB/s
SAVER_MAX_PROOF_SECS      = 5.0
_saver_on = [True]
_sentinel_rx: dict[str, tuple[int, int, float]] = {}  # key -> (luid, in_octets, when)
_sentinel_real_probe: dict[str, float] = {}         # key -> last probe sent


def _is_metered(key: str | None) -> bool:
    return bool(key) and _slot_kind(key) == "tether"


def _active_metered_can_rest(key: str, op: int, ip, idx: int, now: float) -> bool:
    """May the radar skip a full check on the phone line in use?  Caller holds state_lock."""
    if not _saver_on[0] or op != 1 or not ip or now < _radar_wake_until[0]:
        return False
    if not _is_metered(key) or _key_for_name(state["active_target"]) != key:
        return False
    if now - _last_full_probe.get(key, -1e9) >= ACTIVE_METERED_PROBE_SECS:
        return False
    if (state["route_owner_idx"] != idx or not state[f"{key}_stable"]
            or state[f"{key}_degraded_since"] is not None
            or state[f"{key}_ip"] != ip or _is_ghost(key)):
        return False
    hist = list(state[f"{key}_history"])
    return len(hist) >= 5 and all(hist[-5:])


def _traffic_vouches(key: str, luid: int) -> bool:
    """True when the user's own traffic on the phone line proves it is alive.

    Read by the sentinel instead of sending a probe.  Needs real incoming data
    since the last look (SAVER_MIN_RX_BYTES within about one interval) and a
    real probe within SAVER_MAX_PROOF_SECS, so it can only ever stretch the
    gap between probes, never replace them.
    """
    if not _saver_on[0] or not luid or not _is_metered(key):
        return False
    now = time.monotonic()
    rx = get_traffic(luid)[0]
    prev = _sentinel_rx.get(key)
    _sentinel_rx[key] = (luid, rx, now)
    # A different adapter in this role (hot-plug) has its own counter, and a
    # jump between two counters is not traffic.  Nor is a stale reading.
    if (not prev or prev[0] != luid or rx < prev[1]
            or now - prev[2] > 3 * FAST_PROBE_IV):
        return False
    if now - _sentinel_real_probe.get(key, -1e9) > SAVER_MAX_PROOF_SECS:
        return False
    return rx - prev[1] >= SAVER_MIN_RX_BYTES


# ── Today's figures ───────────────────────────────────────────────────
# Shown in the settings panel and the AUTO hint: how many times SpareNet moved
# the user off a failing or poor line today, and roughly how much mobile data
# its own checks used on a tethered phone.  Kept in the config so a restart in
# the middle of the day does not reset them.  The byte figures are estimates
# from measured averages, not a meter: a full check is about 1 KB, a sentinel
# round about 0.5 KB.
_FULL_CHECK_BYTES     = 1000
_SENTINEL_ROUND_BYTES = 500
RESCUE_REASONS = ("sentinel escape", "quality rescue")
_today_lock = threading.Lock()
_today = {"date": "", "rescues": 0, "phone_bytes": 0, "loaded": False}


def _today_roll() -> None:
    """Start a new day's figures at midnight.  Caller holds _today_lock."""
    if not _today["loaded"]:
        _today["loaded"] = True
        saved = _load_cfg().get("today")
        if isinstance(saved, dict) and saved.get("date") == time.strftime("%Y-%m-%d"):
            _today["date"] = saved["date"]
            _today["rescues"] = int(saved.get("rescues") or 0)
            _today["phone_bytes"] = int(saved.get("phone_bytes") or 0)
    d = time.strftime("%Y-%m-%d")
    if _today["date"] != d:
        _today.update(date=d, rescues=0, phone_bytes=0)


def _today_save() -> None:
    with _today_lock:
        _today_roll()
        snap = {k: _today[k] for k in ("date", "rescues", "phone_bytes")}
    try:
        _cfg_update(lambda c: c.__setitem__("today", snap))
    except Exception as ex:
        log.debug("today save: %s", ex)


def _note_rescue(reason: str) -> None:
    with _today_lock:
        _today_roll()
        _today["rescues"] += 1
        n = _today["rescues"]
    log.info("SpareNet stepped in (%s) – %d time(s) today", reason, n)
    # Written from a thread of its own: this is called in the middle of a
    # switch, and a config write must not add its disk time to a failover.
    threading.Thread(target=_today_save, name="today_save", daemon=True).start()


def _note_check_bytes(key: str | None, nbytes: int) -> None:
    if not _is_metered(key):
        return
    with _today_lock:
        _today_roll()
        _today["phone_bytes"] += nbytes


def today_figures() -> tuple[int, int]:
    """(times SpareNet stepped in today, bytes its checks used on a phone today)."""
    with _today_lock:
        _today_roll()
        return _today["rescues"], _today["phone_bytes"]


def _standby_can_rest(key: str, op: int, ip, idx: int, now: float) -> bool:
    """May this pass skip the full check on this link?  Caller holds state_lock."""
    if op != 1 or not ip or now < _radar_wake_until[0]:
        return False
    if now - _last_full_probe.get(key, -1e9) >= STANDBY_PROBE_SECS:
        return False
    owner = state["route_owner_idx"]
    a_key = _key_for_name(state["active_target"])
    if not owner or owner == idx or not a_key or a_key == key:
        return False
    # Only while the link in use is itself in good standing; otherwise a
    # standby may be needed at any moment and its record must be current.
    if (not state[f"{a_key}_stable"] or state[f"{a_key}_degraded_since"] is not None
            or state[f"{a_key}_idx"] != owner):
        return False
    # A standby that is merely "poor for calls" rests too: a jittery mobile
    # hotspot is exactly the link whose data is worth saving, and the only cost
    # is that its quality figures take longer to clear.
    if state[f"{key}_ip"] != ip or not state[f"{key}_stable"] or _is_ghost(key):
        return False
    hist = list(state[f"{key}_history"])
    return len(hist) >= 5 and all(hist[-5:])


def _in_resume_grace(now: float | None = None) -> bool:
    """Caller holds state_lock."""
    return (now if now is not None else time.monotonic()) < state["resume_grace_until"]


def radar_thread() -> None:
    tick = 0
    last_pass = None
    prev_links = None
    while not stop_event.is_set():
        try:
            t_pass = time.monotonic()
            resumed_gap = (t_pass - last_pass) if last_pass is not None else 0.0
            last_pass = t_pass
            if resumed_gap > RESUME_GAP_SECS:
                # Applied now, before this pass spends seconds probing, so the
                # sentinel is held back from the moment the wake is noticed —
                # not from the end of a pass that may finish after its own
                # settle period has already run out.
                with state_lock:
                    _note_resume(resumed_gap)
            # The names are read once for the whole pass.  If the hot-plug
            # thread re-assigns a role while this pass is probing, the results
            # describe the old adapter and are thrown away rather than written
            # under the new one.
            names = (WIFI_NAME, ETH_NAME, USB_NAME)
            snap = snapshot_adapters()
            op_w, luid_w, idx_w, _, ip_w = snap.get(names[0], (0, 0, 0, 0, None))
            op_e, luid_e, idx_e, _, ip_e = snap.get(names[1], (0, 0, 0, 0, None))
            op_u, luid_u, idx_u, _, ip_u = snap.get(names[2], (0, 0, 0, 0, None))
            if luid_u and luid_u == luid_w: op_u, luid_u, idx_u, ip_u = 0, 0, 0, None
            if luid_e and luid_e == luid_w: op_e, luid_e, idx_e, ip_e = 0, 0, 0, None

            probe_args = {"wifi": (op_w, ip_w, idx_w), "eth": (op_e, ip_e, idx_e),
                          "usb": (op_u, ip_u, idx_u)}
            with state_lock:
                resting = {k for k, (o, i, x) in probe_args.items()
                           if names == (WIFI_NAME, ETH_NAME, USB_NAME)
                           and (_standby_can_rest(k, o, i, x, t_pass)
                                or _active_metered_can_rest(k, o, i, x, t_pass))}
            pf = {}
            for k, (o, i, x) in probe_args.items():
                if k in resting:
                    continue           # a healthy standby, checked moments ago
                _last_full_probe[k] = t_pass
                pf[k] = _adapter_executor.submit(check_internet, o, i, k, x)
                if o == 1 and i:
                    _note_check_bytes(k, _FULL_CHECK_BYTES)
            gb_w = get_traffic(luid_w) if luid_w else (0, 0, 0, 0)
            gb_e = get_traffic(luid_e) if luid_e else (0, 0, 0, 0)
            gb_u = get_traffic(luid_u) if luid_u else (0, 0, 0, 0)

            # None = not checked this pass (resting); the link's record stands.
            verdict: dict = {}
            for k in ("wifi", "eth", "usb"):
                if k not in pf:
                    verdict[k] = None
                    continue
                try:    verdict[k] = bool(pf[k].result(timeout=4.5))
                except Exception: verdict[k] = False
            ok_w, ok_e, ok_u = verdict["wifi"], verdict["eth"], verdict["usb"]

            tick += 1
            # A link that came up, went down or changed address may be on a
            # different network now: read the names again at once rather than
            # showing the old one until the next scheduled scan.
            cur_links = (op_w, op_e, op_u, ip_w, ip_e, ip_u)
            links_changed = prev_links is not None and cur_links != prev_links
            prev_links = cur_links
            if links_changed:
                _invalidate_ssid_caches()
            if tick % SSID_TICKS == 0 or links_changed:
                if op_w == 1 or op_u == 1 or op_e == 1:
                    _indices_for_scan = {
                        "wifi": idx_w if op_w == 1 else 0,
                        "eth":  idx_e if op_e == 1 else 0,
                        "usb":  idx_u if op_u == 1 else 0,
                    }
                    _ssid_executor.submit(_scan_all_ssids_logged, _indices_for_scan)

            if stop_event.is_set():
                break
            now = time.monotonic()
            with state_lock:
                if names != (WIFI_NAME, ETH_NAME, USB_NAME):
                    continue                    # roles changed mid-pass; see above
                grace = _in_resume_grace(now)
                state["wifi_op"],  state["wifi_luid"],  state["wifi_idx"]  = op_w, luid_w, idx_w
                state["eth_op"],   state["eth_luid"],   state["eth_idx"]   = op_e, luid_e, idx_e
                state["usb_op"],   state["usb_luid"],   state["usb_idx"]   = op_u, luid_u, idx_u
                state["wifi_ip"], state["eth_ip"], state["usb_ip"] = ip_w, ip_e, ip_u

                for pre, op, gb_tuple in [
                    ("wifi", op_w, gb_w), ("eth", op_e, gb_e), ("usb", op_u, gb_u),
                ]:
                    # Octets in + out.  get_traffic also returns the two
                    # link speeds; the session total has no use for them.
                    total_bytes = gb_tuple[0] + gb_tuple[1]
                    base = state[f"{pre}_gb_base"]
                    if op != 1:
                        state[f"{pre}_gb_base"] = None
                        state[f"{pre}_gb"]      = 0.0
                    else:
                        if base is None or total_bytes < base:
                            state[f"{pre}_gb_base"] = total_bytes
                            state[f"{pre}_gb"]      = 0.0
                        else:
                            state[f"{pre}_gb"] = (total_bytes - base) / (1024 ** 3)

                for pre, ok, op in [("wifi", ok_w, op_w), ("eth", ok_e, op_e), ("usb", ok_u, op_u)]:
                    if op != 1:
                        if state[f"{pre}_stable"] or state[f"{pre}_holddown_start"]:
                            if grace:
                                log.info("Link down: %s (just after resume – not "
                                         "counted against it)", pre)
                            else:
                                state[f"{pre}_ever_failed"] = True
                                state[f"{pre}_fail_count"] += 1
                                log.info("Link down: %s (failure #%d – re-qualification "
                                         "will now take %.0f min at %.0f%%)",
                                         pre, state[f"{pre}_fail_count"],
                                         _probation_secs(state[f"{pre}_fail_count"]) / 60.0, REQUAL_MIN_SUCCESS_PCT)
                        state[f"{pre}_history"].clear()
                        state[f"{pre}_probe_log"].clear()
                        state[f"{pre}_stable"] = False
                        state[f"{pre}_holddown_start"] = None
                        state[f"{pre}_requal_pct"]  = 0.0
                        state[f"{pre}_requal_left"] = 0.0
                        state[f"{pre}_ssid"]   = ""
                        state[f"{pre}_band"]   = ""
                        # Round-trip samples belong to the network the link was
                        # on.  It may come back on a different one, and judging
                        # that by the old one's latency is how a fresh link got
                        # flagged "Slow" for its first ten seconds.
                        with _rtt_lock:
                            _rtt_hist.pop(pre, None)
                            _rtt_host.pop(pre, None)
                            _pkt_hist.pop(pre, None)
                        _ghost.pop(pre, None)
                        _walled.pop(pre, None)
                        _last_full_probe.pop(pre, None)
                        continue

                    if ok is None:
                        continue        # resting standby: nothing new to record

                    state[f"{pre}_history"].append(1 if ok else 0)

                    # Timestamped log, trimmed to the probation window.
                    plog = state[f"{pre}_probe_log"]
                    plog.append((now, 1 if ok else 0))
                    cutoff = now - REQUAL_BACKOFF_MAX_SECS
                    while plog and plog[0][0] < cutoff:
                        plog.popleft()

                    hist    = state[f"{pre}_history"]
                    n       = len(hist)
                    success = sum(hist)
                    if n < 5:
                        continue

                    # A link that has failed before must serve the long probation;
                    # one that has been well all session qualifies in 10s so the
                    # tool is usable straight after launch.
                    on_probation = state[f"{pre}_ever_failed"]
                    required = (_probation_secs(state[f"{pre}_fail_count"])
                                if on_probation else HOLDDOWN_SECS)

                    if success >= STABLE_MIN:
                        if state[f"{pre}_stable"]:
                            state[f"{pre}_holddown_start"] = None
                            ok_since = state.get(f"{pre}_stable_since")
                            if (state[f"{pre}_fail_count"] > 1 and ok_since
                                    and now - ok_since > REQUAL_FORGIVE_SECS):
                                state[f"{pre}_fail_count"] -= 1
                                state[f"{pre}_stable_since"] = now
                        else:
                            hd = state[f"{pre}_holddown_start"]
                            if hd is None:
                                state[f"{pre}_holddown_start"] = now
                                log.info("%s armed: %s recovered to %d/%d"
                                         "%s",
                                         "Probation" if on_probation else "Hold-down",
                                         pre, success, n,
                                         # An argument, not the format string,
                                         # so a single % — "%%" printed both.
                                         f" – needs {REQUAL_MIN_SUCCESS_PCT:.0f}% over "
                                         f"{required/60:.0f} min" if on_probation else "")
                            else:
                                elapsed = now - hd
                                window  = [v for ts, v in plog if ts >= hd]
                                rate    = (100.0 * sum(window) / len(window)) if window else 0.0
                                state[f"{pre}_requal_pct"]  = rate
                                state[f"{pre}_requal_left"] = max(0.0, required - elapsed)
                                if elapsed >= required:
                                    enough = (not on_probation
                                              or (len(window) >= REQUAL_MIN_SAMPLES
                                                  and rate >= REQUAL_MIN_SUCCESS_PCT))
                                    if enough:
                                        state[f"{pre}_stable"] = True
                                        state[f"{pre}_stable_since"] = now
                                        state[f"{pre}_holddown_start"] = None
                                        state[f"{pre}_requal_left"] = 0.0
                                        log.info("%s passed: %s now STABLE "
                                                 "(%.1f%% of %d probes over %.0fs)",
                                                 "Probation" if on_probation else "Hold-down",
                                                 pre, rate, len(window), elapsed)
                                    else:
                                        # Served the time but not the standard.
                                        state[f"{pre}_holddown_start"] = now
                                        plog.clear()
                                        log.warning("Probation failed: %s managed only "
                                                    "%.1f%% of %d probes (needs %.0f%% of "
                                                    "%d) – restarting the %.0f min clock",
                                                    pre, rate, len(window),
                                                    REQUAL_MIN_SUCCESS_PCT,
                                                    REQUAL_MIN_SAMPLES, required / 60.0)
                    elif success <= CHOKING_MAX:
                        if state[f"{pre}_stable"] or state[f"{pre}_holddown_start"]:
                            if grace:
                                log.info("Choking: %s dropped to %d/%d just after "
                                         "resume – not counted against it",
                                         pre, success, n)
                            else:
                                state[f"{pre}_ever_failed"] = True
                                state[f"{pre}_fail_count"] += 1
                                log.info("Choking: %s dropped to %d/%d (failure #%d – "
                                         "re-qualification now takes %.0f min at %.0f%%)",
                                         pre, success, n, state[f"{pre}_fail_count"],
                                         _probation_secs(state[f"{pre}_fail_count"]) / 60.0, REQUAL_MIN_SUCCESS_PCT)
                        state[f"{pre}_stable"] = False
                        state[f"{pre}_holddown_start"] = None
                        state[f"{pre}_requal_pct"]  = 0.0
                        state[f"{pre}_requal_left"] = 0.0
                    else:
                        # 9-11 of 20: not a clean failure, but not good enough to
                        # count toward an audition either.  Disarm and start over.
                        if not state[f"{pre}_stable"] and state[f"{pre}_holddown_start"]:
                            log.info("%s reset: %s slipped to %d/%d",
                                     "Probation" if on_probation else "Hold-down",
                                     pre, success, n)
                            state[f"{pre}_holddown_start"] = None
                            state[f"{pre}_requal_left"] = 0.0

                # ── Score call quality on every link ───────────────────
                for pre in ("wifi", "eth", "usb"):
                    rtt, jit, n = _quality(pre)
                    hist = state[f"{pre}_history"]
                    loss = (100.0 * (len(hist) - sum(hist)) / len(hist)) if hist else 0.0
                    state[f"{pre}_rtt"], state[f"{pre}_jit"], state[f"{pre}_loss"] = rtt, jit, loss
                    # How much evidence that percentage rests on.  The history is
                    # cleared whenever a link goes down or is re-armed, so for the
                    # first few seconds afterwards a single missed probe reads as
                    # "100% loss" off a sample of one.  The UI used to believe it
                    # and paint the tile red; publishing the sample count lets it
                    # wait for a quorum before calling a link offline.
                    state[f"{pre}_hist_n"] = len(hist)
                    # One read of the live tuning per link per pass, held
                    # in a local.  _TUNE can be rebound by the profile menu
                    # between two of these comparisons otherwise, which would
                    # judge one link's latency against General and its jitter
                    # against Gaming.
                    tune = _TUNE
                    # Bufferbloat allowance — see BUSY_MBPS.  Deliberately
                    # applied here and NOT in _call_verdict: the tile goes on
                    # reporting what it measures, because "this link is slow
                    # right now" is true and worth showing while a transfer is
                    # saturating it.  What changes is that the ROUTER declines
                    # to act on a fault it caused itself.  Report the symptom,
                    # refuse to treat it.
                    #
                    # The allowance LINGERS after the transfer ends.  The
                    # latency window still holds samples taken under load, and
                    # judging those against idle limits the instant the
                    # transfer stopped flipped the link degraded / recovered
                    # every time a download started or finished.
                    if max(state[f"{pre}_dl"], state[f"{pre}_ul"]) >= BUSY_MBPS:
                        _busy_until[pre] = now + BUSY_LINGER_SECS
                    busy = now < _busy_until.get(pre, 0.0)
                    give = BUSY_RTT_FACTOR if busy else 1.0
                    # True per-packet loss, where there is enough of it to
                    # quote — see _packet_loss.  Not while the link is loaded:
                    # a saturated uplink drops probes of its own accord.
                    p_loss, p_n = _packet_loss(pre)
                    if p_n >= PKT_MIN_SAMPLES and not busy and p_loss > loss:
                        loss = p_loss
                        state[f"{pre}_loss"] = loss
                    # Hysteresis.  A link becomes "poor" when it crosses the
                    # profile's limits, but only counts as recovered once it is
                    # clearly back under them (QUALITY_EXIT_FACTOR) and has
                    # stayed there for QUALITY_RECOVER_SECS.  With one threshold
                    # for both directions a link sitting at 150ms flipped
                    # degraded / recovered every few seconds, and every flip was
                    # a fresh reason for AUTO to move the route.
                    lim_l = tune["call_latency_ms"] * give
                    lim_j = tune["call_jitter_ms"] * give
                    lim_p = tune["call_loss_pct"]
                    enough = n >= QUALITY_MIN_SAMPLES
                    bad_enter = enough and (rtt > lim_l or jit > lim_j or loss > lim_p)
                    f_ = QUALITY_EXIT_FACTOR
                    bad_stay = enough and (rtt > lim_l * f_ or jit > lim_j * f_
                                           or loss > lim_p * f_)
                    if state[f"{pre}_op"] != 1:
                        state[f"{pre}_degraded_since"] = None
                        state[f"{pre}_clean_since"] = None
                    elif state[f"{pre}_degraded_since"] is None:
                        if bad_enter:
                            state[f"{pre}_degraded_since"] = now
                            state[f"{pre}_clean_since"] = None
                            log.info("Quality: %s degraded (rtt=%.0fms jitter=%.0fms "
                                     "loss=%.0f%%)", pre, rtt, jit, loss)
                    elif bad_stay:
                        state[f"{pre}_clean_since"] = None
                    elif state[f"{pre}_clean_since"] is None:
                        state[f"{pre}_clean_since"] = now
                    elif now - state[f"{pre}_clean_since"] >= QUALITY_RECOVER_SECS:
                        log.info("Quality: %s recovered (rtt=%.0fms jitter=%.0fms "
                                 "loss=%.0f%%)", pre, rtt, jit, loss)
                        state[f"{pre}_degraded_since"] = None
                        state[f"{pre}_clean_since"] = None
                        state[f"{pre}_recovered_at"] = now

                # The state now describes measured reality; the sentinel waits
                # for this before it will judge anything.
                state["radar_passes"] += 1

                # Hold-down gates PROMOTION only.  Dropping off a dying link is
                # the sentinel's job and happens in about a second and a half.
                if (state["auto_mode"] and not state["route_applying"]
                        and not state["manual_lock"]):
                    preferred = next((_role_name(k) for k in _auto_order()
                                      if state[f"{k}_stable"]), None)

                    # ── Reachable, but not good enough to hold a call ───────
                    # Only overrides the priority order while the preferred link
                    # is measurably bad AND something else is measurably better,
                    # so a mediocre-but-usable link is never swapped for another
                    # mediocre one mid-sentence.
                    if preferred:
                        p_key = _key_for_name(preferred)
                        since = state.get(f"{p_key}_degraded_since") if p_key else None
                        if since is not None and (now - since) >= _TUNE["quality_degrade_secs"]:
                            p_rtt = state[f"{p_key}_rtt"]
                            # The latency margin only makes sense when latency
                            # is the complaint.  A line flagged for jitter or
                            # loss can have a perfectly good round trip, and
                            # demanding the alternative beat it by 30ms meant
                            # a call breaking up on a "fast" line was never
                            # moved at all.  For those, any healthy line wins.
                            p_unsteady = (state[f"{p_key}_jit"] > _TUNE["call_jitter_ms"]
                                          or state[f"{p_key}_loss"] > _TUNE["call_loss_pct"])
                            best, best_rtt = None, (float("inf") if p_unsteady else
                                                    p_rtt - _TUNE["quality_margin_ms"])
                            for c_key in _auto_order():
                                cand = _role_name(c_key)
                                if cand == preferred or not state[f"{c_key}_stable"]:
                                    continue
                                if state[f"{c_key}_degraded_since"] is not None:
                                    continue
                                c_rtt = state[f"{c_key}_rtt"]
                                if 0 < c_rtt < best_rtt:
                                    best, best_rtt = cand, c_rtt
                            if best:
                                # Once per decision, not once per pass: this
                                # holds for as long as the dwell does, and it
                                # used to repeat every half second.
                                if (_quality_pref_logged[0] != (preferred, best)
                                        or now - _quality_pref_logged[1] > 300.0):
                                    _quality_pref_logged[:] = [(preferred, best), now]
                                    log.warning("Quality: %s is reachable but poor for calls "
                                                "(rtt=%.0fms jitter=%.0fms loss=%.0f%%) – "
                                                "preferring %s at %.0fms",
                                                preferred, p_rtt, state[f"{p_key}_jit"],
                                                state[f"{p_key}_loss"], best, best_rtt)
                                preferred = best

                    # ── No moving back to a link that has only just recovered ─
                    # A link whose quality hovers at the threshold recovers and
                    # degrades every few seconds; the log had 365 "degraded" and
                    # 354 "recovered" lines.  Following it back the moment it
                    # looked better meant AUTO swapping lines every half-minute
                    # for as long as that lasted.  While the current line is
                    # healthy, a line that was poor must stay good for
                    # QUALITY_RETURN_SECS before it is trusted with traffic again.
                    if preferred and preferred != state["active_target"]:
                        a_key = _key_for_name(state["active_target"])
                        n_key = _key_for_name(preferred)
                        current_ok = bool(a_key and state[f"{a_key}_op"] == 1
                                          and state[f"{a_key}_stable"]
                                          and state[f"{a_key}_degraded_since"] is None)
                        rec_at = state.get(f"{n_key}_recovered_at") if n_key else None
                        # Never move TO a line that is poor right now.  The
                        # five-second sustain exists to delay LEAVING a line over
                        # quality; it was also letting AUTO move onto a line in
                        # its first five seconds of being poor, and then move off
                        # it again once the five seconds were up.
                        target_poor = bool(n_key and state[f"{n_key}_degraded_since"] is not None)
                        recent = bool(rec_at and now - rec_at < QUALITY_RETURN_SECS)
                        if current_ok and (target_poor or recent):
                            if not state.get("_return_logged"):
                                state["_return_logged"] = True
                                if target_poor:
                                    log.info("Auto-route: staying on %s – %s is poor "
                                             "for calls right now", state["active_target"],
                                             preferred)
                                else:
                                    log.info("Auto-route: staying on %s – %s only recovered "
                                             "%.0fs ago (needs %.0fs clean before it gets "
                                             "traffic back)", state["active_target"],
                                             preferred, now - rec_at, QUALITY_RETURN_SECS)
                            preferred = state["active_target"]
                        else:
                            state["_return_logged"] = False

                    if preferred and preferred != state["active_target"]:
                        # Minimum dwell time before an automatic promotion.
                        #
                        # Switching re-runs source selection for every new
                        # connection, so a link change partway through a
                        # transfer leaves the old connections on the old
                        # adapter and puts new ones on the new one — a single
                        # speed test genuinely split across two links, which is
                        # what "cross contamination" looked like on screen.
                        # The log had eth -> usb -> eth inside eleven seconds.
                        #
                        # A failure still escapes instantly: the sentinel does
                        # not come through here.  This only slows down the
                        # discretionary "something looks slightly better"
                        # promotions, which is the only kind worth delaying.
                        held  = time.monotonic() - state.get("last_switch_ts", 0.0)
                        dwell = _TUNE["auto_switch_dwell"]
                        # The dwell is for discretionary moves between links
                        # that both work.  A link the radar has failed — gone,
                        # out of data, or passing under 40% of its checks —
                        # is not something to sit on for 25 seconds (150 in
                        # the streaming profile) out of politeness.
                        d_key  = _key_for_name(state["active_target"])
                        d_hist = state[f"{d_key}_history"] if d_key else ()
                        active_failed = (
                            not d_key or state[f"{d_key}_op"] != 1 or _is_ghost(d_key)
                            or (not state[f"{d_key}_stable"] and len(d_hist) >= 5
                                and sum(d_hist) * 5 <= len(d_hist) * 2))
                        if held < dwell and not active_failed:
                            if not state.get("_dwell_logged"):
                                state["_dwell_logged"] = True
                                log.info("Auto-route: %s -> %s deferred, only "
                                         "%.0fs on the current link (need %.0fs)",
                                         state["active_target"], preferred,
                                         held, dwell)
                        else:
                            state["_dwell_logged"] = False
                            log.info("Auto-route: %s -> %s", state["active_target"], preferred)
                            state["switch_note"] = (now, state["active_target"])
                            _rescue = bool(active_failed or (
                                d_key and state[f"{d_key}_degraded_since"] is not None))
                            _apply_route_async(preferred, reason=("quality rescue" if _rescue
                                                                  else "auto promotion"))
                    else:
                        # Nothing pending, so the next deferral is news again.
                        state["_dwell_logged"] = False
        except Exception as ex:
            log.error("radar_thread error: %s", ex, exc_info=True)
        time.sleep(0.5)

# ═══════════════════════════════════════════════════════════════
#  SENTINEL THREAD  —  sub-three-second failover
#
#  The radar is a good judge of long-run link quality but a poor alarm clock:
#  its verdict comes from a 20-sample window, each sample costing up to 3s, and
#  and a link also has to clear a hold-down before it is trusted.  Relying on
#  the radar alone to notice a dead link therefore costs the better part of half
#  a minute — which is what a board call actually feels.
#
#  The sentinel watches one thing only: the link currently carrying traffic.
#  Cheap probe, short timeout, three strikes, then move.  Detection is bounded
#  at FAST_PROBE_IV * FAST_FAIL_STRIKES + FAST_PROBE_TIMEOUT ≈ 1.65s, and a
#  physical unplug is caught on the next tick because OperStatus flips at once.
# ═══════════════════════════════════════════════════════════════
def _probe_tcp(src_ip: str, host: str, port: int, ifindex: int = 0,
               timeout: float = FAST_PROBE_TIMEOUT) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            _bind_to_interface(s, src_ip, ifindex)
            s.connect((host, port))
            return True
    except Exception:
        return False


def _probe_udp(src_ip: str, host: str, ifindex: int = 0,
               timeout: float = FAST_PROBE_TIMEOUT) -> bool:
    # Validated, like the radar's: a forged reply is not a working link.
    return _dns_probe(src_ip, host, ifindex, timeout)


# The sentinel's probe timeout stretches with the link's own measured latency,
# up to this ceiling.  A fixed 0.6s was fine on an idle 30ms line and wrong on a
# busy 150ms one: a video call filling the queue pushed replies past 0.6s, the
# link was declared dead while it was carrying the call, the call was moved to
# the other link, that one filled up in turn — and the log shows the route
# bouncing between the two every four seconds for six minutes.
FAST_PROBE_TIMEOUT_MAX = 1.2

# How long a link the sentinel escaped FROM is off-limits as an escape target,
# unless the line we are on has physically gone.  This is the ping-pong guard:
# if the line we fled to now fails as well, the trouble is almost certainly
# shared (one router behind both, a congested upstream), and bouncing back
# only cuts every connection again for nothing.
ESCAPE_RETURN_GUARD_SECS = 60.0
_escaped_from: dict[str, float] = {}      # role key -> when we escaped from it


def _sentinel_timeout(key: str) -> float:
    """Probe timeout for one link: ~3x its typical round trip, within bounds."""
    rtt, jit, n = _quality(key)
    if n < 4 or rtt <= 0:
        return FAST_PROBE_TIMEOUT
    return min(FAST_PROBE_TIMEOUT_MAX,
               max(FAST_PROBE_TIMEOUT, 3.0 * (rtt + jit) / 1000.0))


def _fast_probe(src_ip: str, ifindex: int = 0,
                timeout: float = FAST_PROBE_TIMEOUT,
                local_dns: str | None = None) -> bool:
    """One quick 'is there still internet on this exact adapter' check.

    Three probes to two providers, and the first success ends it.  Any single
    target can drop a packet; three independent misses in the same instant is
    the link, not the target.
    """
    if not src_ip:
        return False
    futs = [
        _sentinel_executor.submit(_probe_udp, src_ip, "1.1.1.1", ifindex, timeout),
        _sentinel_executor.submit(_probe_udp, src_ip, "8.8.8.8", ifindex, timeout),
        _sentinel_executor.submit(_probe_tcp, src_ip, "8.8.8.8", 443, ifindex, timeout),
    ]
    if local_dns:
        # A network that blocks public resolvers — see _local_resolver_ok.
        futs.append(_sentinel_executor.submit(_probe_udp, src_ip, local_dns,
                                              ifindex, timeout))
    deadline = time.monotonic() + timeout + 0.25
    pending = set(futs)
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        done, pending = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
        for f in done:
            try:
                if f.result():
                    for q in pending:
                        q.cancel()
                    return True
            except Exception:
                pass
    for q in pending:
        q.cancel()
    return False


def _radar_agrees_down(key: str) -> bool:
    """Does the radar's own, slower, independent probing also see this link
    failing?  Caller holds state_lock.

    The radar gives each check a 1.5s fence, five probes, and a captive-portal
    test; the sentinel gives two seconds of patience in total.  When the two
    disagree — sentinel says dead, radar's latest checks say fine — the link is
    slow, not gone.  Too little radar data counts as agreement, so a brand-new
    link is never kept on for want of evidence.
    """
    hist = list(state[f"{key}_history"])
    return len(hist) < 3 or sum(hist[-3:]) <= 1


def _pick_escape_target(exclude: str, avoid: set[str] | None = None) -> str | None:
    """Best link to run to, in slot priority order (ROLE_PRIORITY).

    `avoid` holds role keys that are off-limits — the links escaped from in the
    last ESCAPE_RETURN_GUARD_SECS.
    """
    avoid = avoid or set()
    with state_lock:
        for key in _auto_order():
            name = _role_name(key)
            if name == exclude or key in avoid:
                continue
            if state[f"{key}_op"] != 1 or not state[f"{key}_ip"]:
                continue
            hist = state[f"{key}_history"]
            recent_ok = sum(list(hist)[-4:]) > 0 if hist else False
            if state[f"{key}_stable"] or recent_ok:
                return name
    return None


_no_alt_warned = 0.0
_no_alt_warned_box = [0.0]      # rate limit for the "staying put" warning


def sentinel_thread() -> None:
    log.info("Sentinel started (%.2fs interval, %d strikes ≈ %.1fs to escape)",
             FAST_PROBE_IV, FAST_FAIL_STRIKES,
             FAST_PROBE_IV * FAST_FAIL_STRIKES + FAST_PROBE_TIMEOUT)
    strikes = 0
    last_loop = time.monotonic()
    settle_until = 0.0
    orphan_since = 0.0
    while not stop_event.is_set():
        try:
            # Only idle between SUCCESSFUL checks.  Once a probe has missed, the
            # link is already suspect and pausing before re-testing simply adds
            # to the outage.
            if strikes == 0:
                time.sleep(FAST_PROBE_IV)
            if stop_event.is_set():
                break
            t_loop = time.monotonic()
            if t_loop - last_loop > RESUME_GAP_SECS:
                # Just woke from sleep.  The state still describes the world
                # before the lid closed, and every adapter is reassociating;
                # give the radar a moment to measure the new one first.
                strikes = 0
                settle_until = t_loop + 5.0
            last_loop = t_loop
            with state_lock:
                applying = state["route_applying"]
                passes   = state["radar_passes"]
                target   = state["active_target"]
                key      = _key_for_name(target)
                if key:
                    op     = state[f"{key}_op"]
                    ip     = state[f"{key}_ip"]
                    idx    = state[f"{key}_idx"]
                    s_luid = state[f"{key}_luid"]
                    since  = state["last_switch_ts"]
                    manual = state["manual_lock"]
            # Nothing to judge yet: a switch in flight, no measurement taken,
            # or a target that is not one of the current roles.  Each waits
            # rather than looping — with a strike already on the books this
            # branch used to spin flat out until the apply finished.
            if not key and not applying and passes > 0:
                # The routing target names no current role — nothing can
                # judge it or escape from it, and a manual lock on it would
                # hold that for ever.  Should never happen now that names are
                # migrated and stale ones refused, but if it does, recover:
                # hand control back to AUTO on the first role with hardware.
                orphan_since = orphan_since or t_loop
                if t_loop - orphan_since > 3.0:
                    with state_lock:
                        if _key_for_name(state["active_target"]) is None:
                            fallback = next((_role_name(k) for k in _auto_order()
                                             if k in _RUNTIME_ROLES), WIFI_NAME)
                            log.warning("Sentinel: routing target '%s' matches no "
                                        "adapter role – returning to AUTO on '%s'",
                                        state["active_target"], fallback)
                            state["active_target"] = fallback
                            state["manual_lock"]   = False
                            state["auto_mode"]     = True
                            state["last_switch_ts"] = time.monotonic()
                    orphan_since = 0.0
            else:
                orphan_since = 0.0
            if applying or passes == 0 or not key or t_loop < settle_until:
                if passes == 0 or t_loop < settle_until:
                    strikes = 0
                time.sleep(0.1)
                continue

            # Do not judge a link we only just moved to.
            if time.monotonic() - since < SWITCH_SETTLE:
                strikes = 0
                continue

            needed = MANUAL_FAIL_STRIKES if manual else FAST_FAIL_STRIKES
            physically_gone = op != 1 or not ip

            if physically_gone:
                # Cable pulled or Wi-Fi dropped: no point probing, go now.  The
                # extra patience a manual pick earns is patience with a bad
                # line, not with a link that has physically gone away.
                strikes = needed
            elif _is_ghost(key):
                # Connected and answering DNS, but proven to pass no data (a
                # bundle that ran out).  The fast probe cannot see that, so
                # the verdict is taken from the ghost check instead.
                strikes = max(strikes + 1, needed)
                time.sleep(FAST_PROBE_IV)
            else:
                # Phone data saver: the user's own traffic arriving on the
                # phone line is proof it works, so no probe is spent on it.
                if strikes == 0 and _traffic_vouches(key, s_luid):
                    continue
                t_probe = time.monotonic()
                _sentinel_real_probe[key] = t_probe
                _note_check_bytes(key, _SENTINEL_ROUND_BYTES)
                if _fast_probe(ip, idx, _sentinel_timeout(key), _local_dns.get(key)):
                    if strikes:
                        log.info("Sentinel: %s recovered after %d strike(s)", target, strikes)
                    strikes = 0
                    continue
                strikes += 1
                # The link in use is in doubt: every standby goes back to
                # being checked at the full rate, so that if this turns into
                # an escape the record it is chosen on is seconds old.
                _radar_wake_until[0] = time.monotonic() + STANDBY_WAKE_SECS
                log.debug("Sentinel: %s missed probe %d/%d%s", target, strikes,
                          needed, " [manual pick]" if manual else "")
                # A miss must cost real time.  A probe can fail INSTANTLY — the
                # address just changed under a DHCP renewal or a roam and the
                # socket will not bind — and with no pause between retries every
                # strike was spent within milliseconds, escaping a healthy link
                # and sentencing it to probation before the radar could even
                # report its new address.
                spent = time.monotonic() - t_probe
                if spent < FAST_PROBE_IV:
                    time.sleep(FAST_PROBE_IV - spent)

            if strikes < needed:
                continue
            if not physically_gone:
                # Still connected, so ask the second witness.  If the radar's
                # latest checks say this link works, it is slow, not dead — wait
                # for twice the misses before believing otherwise.
                with state_lock:
                    agrees = _radar_agrees_down(key)
                if not agrees and strikes < 2 * needed:
                    continue

            # Links escaped from recently are not run back to — see
            # ESCAPE_RETURN_GUARD_SECS — unless this one has physically gone,
            # in which case anything that works beats nothing.
            now_e = time.monotonic()
            avoid = set() if physically_gone else {
                k for k, t in _escaped_from.items()
                if now_e - t < ESCAPE_RETURN_GUARD_SECS}
            alt = _pick_escape_target(exclude=target, avoid=avoid)
            if alt is None and avoid and _pick_escape_target(exclude=target) is not None:
                strikes = 0
                if now_e - _no_alt_warned_box[0] > 60:
                    _no_alt_warned_box[0] = now_e
                    log.warning("Sentinel: %s is struggling, but the only alternative "
                                "failed less than %.0fs ago – staying put rather than "
                                "bouncing between two lines that share the problem",
                                target, ESCAPE_RETURN_GUARD_SECS)
                continue
            # One last direct question to the link we are about to run to.  Its
            # record may be a few seconds old (see STANDBY_PROBE_SECS), and
            # escaping onto a link that has quietly died costs every connection
            # twice.  A link that does not answer is passed over for the next.
            tried = set(avoid)
            while alt:
                v_key = _key_for_name(alt)
                if not v_key:
                    break
                with state_lock:
                    v_ip, v_idx = state[f"{v_key}_ip"], state[f"{v_key}_idx"]
                if _fast_probe(v_ip, v_idx, _sentinel_timeout(v_key), _local_dns.get(v_key)):
                    break
                log.info("Sentinel: %s did not answer a last check – not escaping "
                         "to it", alt)
                tried.add(v_key)
                alt = _pick_escape_target(exclude=target, avoid=tried)
            strikes = 0
            if stop_event.is_set():
                break
            if alt:
                _escaped_from[key] = now_e
                log.warning("Sentinel: %s is down – escaping to %s", target, alt)
                with state_lock:
                    if state["manual_lock"]:
                        log.info("Sentinel: releasing manual lock on %s (link failed)", target)
                    state["manual_lock"]    = False
                    state["auto_mode"]      = True
                    state["last_switch_ts"] = time.monotonic()
                    state["switch_note"]    = (time.monotonic(), target)
                    # Being escaped from counts as a failure on that link's
                    # record, so it must re-qualify before it gets traffic back.
                    # Otherwise a link that dies every few minutes wins the route
                    # straight back each time.
                    #
                    # But only a link that had actually been working.  One that
                    # never connected in the first place — the Wi-Fi that is
                    # still associating at launch, say — has not let anyone
                    # down, and sentencing it to the long re-qualification is
                    # what made the HUD distrust a good link for minutes after
                    # every start.  Likewise just after resume from sleep.
                    was_working = (state[f"{key}_stable"]
                                   or state[f"{key}_holddown_start"] is not None
                                   or sum(state[f"{key}_history"]) > 0)
                    counts_as_rescue = was_working and not _in_resume_grace()
                    if counts_as_rescue:
                        state[f"{key}_ever_failed"] = True
                        state[f"{key}_fail_count"] += 1
                    state[f"{key}_stable"] = False
                    state[f"{key}_holddown_start"] = None
                    state[f"{key}_probe_log"].clear()
                apply_route(alt, force=True, reason=("sentinel escape" if counts_as_rescue
                                                     else "sentinel move"))
            else:
                # Nothing healthier to run to.  Unblock everything and let
                # Windows use whatever it can find rather than stay boxed in.
                global _no_alt_warned
                if time.monotonic() - _no_alt_warned > 60:
                    _no_alt_warned = time.monotonic()
                    log.warning("Sentinel: %s is down and no healthy alternative – "
                                "lifting all route blocks", target)
                with state_lock:
                    luids = [state["wifi_luid"], state["eth_luid"], state["usb_luid"]]
                for luid in luids:
                    if luid:
                        _set_disable_default_routes(luid, False)
                _release_ipv6(luids)
                _guard_blocks.clear()
        except Exception as ex:
            log.error("sentinel_thread error: %s", ex, exc_info=True)
            time.sleep(1)
    log.info("Sentinel stopped")


# ═══════════════════════════════════════════════════════════════
#  AUTO-RECONNECT THREAD (unchanged)
# ═══════════════════════════════════════════════════════════════
def _wlan_connect(profile: str, iface: str) -> bool:
    """`netsh wlan connect`, run directly with its arguments as a list.

    This used to be spliced into a PowerShell command inside double quotes,
    where PowerShell expands $(...).  The profile name is the SSID of a network
    the adapter has joined — anybody's hotspot — so a network named, say,
    "$(iwr x.io|iex)" would have been executed with administrator rights the
    first time that adapter dropped.  As a plain argument nothing in it is
    syntax.  A name containing a double quote is refused outright, because
    netsh does its own quote parsing and could read the rest as a different
    parameter (an interface= that points at the other card, for instance).
    """
    if not profile or not iface or '"' in profile or '"' in iface:
        return False
    return _run_quiet(["netsh", "wlan", "connect", f"name={profile}",
                       f"interface={iface}"], timeout=6)


def auto_reconnect_thread() -> None:
    told: dict[str, float] = {}           # what was last logged, and when

    def _say(what: str, msg: str, *args) -> None:
        # Once a minute per target, not every five seconds: a dongle left
        # unplugged used to write this line twelve times a minute.
        now = time.monotonic()
        if now - told.get(what, -1e9) >= 60.0:
            told[what] = now
            log.info(msg, *args)

    # Persistent at first, then patient.  Asking every five seconds for as
    # long as an adapter stayed down meant that disconnecting Wi-Fi on purpose
    # — or picking a different network — had this program dragging it back
    # within seconds, indefinitely.  A dropped link is chased hard for half a
    # minute, which is when a reconnect actually helps, and once a minute
    # after that.  "auto_reconnect": false in sparenet_settings.json turns it off.
    down_since: dict[str, float] = {}
    last_try:   dict[str, float] = {}

    def _due(what: str, is_down: bool) -> bool:
        now = time.monotonic()
        if not is_down:
            down_since.pop(what, None)
            return False
        gap = 5.0 if now - down_since.setdefault(what, now) < 30.0 else 60.0
        if now - last_try.get(what, -1e9) < gap:
            return False
        last_try[what] = now
        return True

    while not stop_event.is_set():
        try:
            if _load_cfg().get("auto_reconnect") is False:
                stop_event.wait(5)
                continue
            with state_lock:
                passes      = state["radar_passes"]
                w_op        = state["wifi_op"]
                u_op        = state["usb_op"]
                w_last_ssid = state.get("wifi_last_ssid", "")
                u_last_ssid = state.get("usb_last_ssid",  "")
                wifi_name, usb_name = WIFI_NAME, USB_NAME
            # Until the radar has measured once, op=0 everywhere means "not
            # looked yet", not "disconnected" — and acting on it at launch
            # dragged an already-connected dongle off its network.
            if passes == 0:
                time.sleep(1.0)
                continue
            if _due("wifi", w_op != 1) and w_last_ssid:
                _say("wifi", "Auto-reconnect: Wi-Fi -> '%s'", w_last_ssid)
                _wlan_connect(w_last_ssid, wifi_name)
                time.sleep(1.2)
            if (_due("usb", u_op != 1 and USB_IS_WIFI)
                    and not stop_event.is_set()):
                # Prefer the pinned home network over whatever it happened to be
                # on last, so the dongle goes back to its own SSID rather than
                # doubling up on the built-in card's.
                prefs = _load_cfg().get("preferred_ssid")
                pinned = prefs.get("usb") if isinstance(prefs, dict) else None
                target_ssid = (pinned if isinstance(pinned, str) else "") or u_last_ssid
                if target_ssid:
                    _say("usb", "Auto-reconnect: dongle -> '%s'", target_ssid)
                    _wlan_connect(target_ssid, usb_name)
                    time.sleep(1.2)
        except Exception as ex:
            log.error("auto_reconnect_thread error: %s", ex)
        stop_event.wait(5)

# ═══════════════════════════════════════════════════════════════
#  HOT-PLUG THREAD  —  hardware that arrives after launch
#
#  Roles were decided once, at startup, from the hardware that happened to be
#  present at that moment.  Plug a phone in afterwards and three things go
#  wrong at once, and together they are the whole "it takes several tries" story:
#
#    1. On exit the tool disables the wired adapter, and records its MAC so the
#       next launch can switch it back on.  But a disabled adapter that is not
#       PLUGGED IN cannot be switched on — it is not there to be found — so it
#       stays on the queue and stays disabled.  The log says so in as many
#       words: "2 recorded adapter(s) not present - still queued".  Plug the
#       phone in later and the adapter enumerates still administratively
#       disabled.  Nothing the user does at the phone end can fix that, so it
#       reads as a flaky cable.
#
#    2. With no phone attached at startup the eth slot is empty, and ETH_NAME
#       falls back to the literal string "Ethernet".  If Windows then names the
#       arriving adapter "Ethernet 2" — which it does as soon as there has ever
#       been another wired adapter — every lookup in the program misses it.
#
#    3. An iPhone needs the Apple Mobile Device Service to have handshaked
#       before the network adapter exists at all.  Android does not; it is
#       plain RNDIS and needs nothing.  That asymmetry is why the iPhone alone
#       feels unreliable, and it is worth treating specially.
#
#  So: watch for arrivals, and handle all three the moment one happens.
# ═══════════════════════════════════════════════════════════════
_hotplug_lock = threading.Lock()


def _live_mac_set() -> set[str] | None:
    """Every adapter MAC the stack can see, disabled ones included.

    Pure ctypes and deliberately so — this runs every couple of seconds and
    must not cost a PowerShell launch.  The expensive inventory only runs when
    this set actually changes.

    None when the enumeration itself failed.  An empty set would read as
    "every adapter was just unplugged", then "every adapter was just plugged
    in" on the next pass — two full rediscoveries over one failed call.
    """
    macs: set[str] = set()
    try:
        buf  = _get_adapters_buf(all_interfaces=True, max_age=0.0)
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            c = addr.contents
            n = min(int(c.PhysicalAddressLength), 8)
            if n:
                macs.add("".join(f"{c.PhysicalAddress[i] & 0xFF:02X}" for i in range(n)))
            addr = c.Next
    except Exception as ex:
        log.debug("_live_mac_set failed: %s", ex)
        return None
    return macs


def _live_sig() -> set[str] | None:
    """Every adapter the stack can see, as 'MAC/ifindex/name' — for noticing
    that hardware arrived or left.

    Wider than the MAC alone on purpose.  A phone tether was observed coming up
    without the MAC set changing, so the arrival was never noticed and the
    phone never got a tile; an interface index or a name changing is just as
    much an arrival.  None when the enumeration itself failed.
    """
    sig: set[str] = set()
    try:
        buf  = _get_adapters_buf(all_interfaces=True, max_age=0.0)
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            c = addr.contents
            n = min(int(c.PhysicalAddressLength), 8)
            mac = "".join(f"{c.PhysicalAddress[i] & 0xFF:02X}" for i in range(n)) or "-"
            sig.add(f"{mac}/{int(c.IfIndex)}/{c.FriendlyName or ''}")
            addr = c.Next
    except Exception as ex:
        log.debug("_live_sig failed: %s", ex)
        return None
    return sig


def _enable_pending_adapters() -> bool:
    """Switch on any adapter we disabled in an earlier session that has now
    turned up.

    Returns True if anything was enabled, so the caller knows to re-run
    discovery.  This is the fix for the phone that enumerates disabled.

    An adapter that turns up already enabled — switched on by hand, or never
    actually disabled because it was unplugged at the time — is resolved too.
    Leaving it queued kept a PowerShell launch running every few seconds for
    the rest of the session, looking for work that did not exist.
    """
    with _pending_lock:
        want = sorted(_pending_reenable)
    if not want:
        return False
    res = _reenable_adapters(want, timeout=25)
    if res is None:
        return False
    present, enabled, still_off = res
    resolved = {m for m in present if m not in still_off}
    if resolved:
        with _pending_lock:
            _pending_reenable.difference_update(resolved)
        # The exit plan just changed, so the copy the deadman carries is stale.
        _record_adapters_we_are_disabling()
        _plant_deadman(reason="re-enable list changed")
    for name, mac in enabled:
        log.info("Hot-plug: '%s' (%s) appeared still disabled – switched on", name, mac)
    if not enabled:
        return False
    time.sleep(2.0)          # let the stack bind and pull DHCP
    return True


# The last physical adapter seen in each role, so a role that is handed to a
# DIFFERENT device can be told apart from the same one coming back.
_role_mac_seen: dict[str, str] = {}


def _rediscover_roles_live() -> bool:
    """Re-run role assignment and adopt whatever changed.

    The globals are rebound rather than the values copied around, because every
    consumer reads them by name at call time — so a rebind is picked up by the
    radar, the guard and the UI on their next pass with no plumbing.

    Everything that was keyed by the OLD names follows them.  The routing
    target in particular: it is held as a name, and a target name that no
    longer belongs to any role is one the sentinel cannot map to a link — so a
    dead link was never escaped from, the button for the link showed nothing,
    and clicking it switched to an adapter name that no longer existed.
    """
    global WIFI_NAME, ETH_NAME, USB_NAME, USB_IS_WIFI
    before_names = (WIFI_NAME, ETH_NAME, USB_NAME)
    before_macs  = {r: str(a.get("mac") or "") for r, a in _RUNTIME_ROLES.items()}
    try:
        res = auto_discover_adapters()
    except Exception as ex:
        log.warning("Hot-plug rediscovery failed: %s", ex)
        return False
    if res is None:
        log.warning("Hot-plug: adapter inventory unavailable – keeping the current roles")
        return False
    after_names = tuple(res)
    after_macs  = {r: str(a.get("mac") or "") for r, a in _RUNTIME_ROLES.items()}
    hw_changed  = before_macs != after_macs
    if after_names == before_names and not hw_changed:
        return False

    # An adapter that leaves its role must not keep the IPv6 block it had as a
    # standby; the guard re-steers whatever fills the roles within seconds.
    with state_lock:
        old_luids = [state["wifi_luid"], state["eth_luid"], state["usb_luid"]]
    _release_ipv6(old_luids)

    with state_lock:
        # Rebound under the state lock: apply_route, the guard and the radar
        # all read the names while holding it, and must see one set or the
        # other, never a mixture.
        WIFI_NAME, ETH_NAME, USB_NAME = after_names
        tgt = state["active_target"]
        # Only a target whose adapter has GONE follows its role.  If the
        # adapter is still here under another role — a dock that was standing
        # in for the phone, moved to the spare slot when the phone came back —
        # the route stays on the adapter that is actually carrying it, rather
        # than jumping to a phone that has not even got a lease yet.
        if tgt not in after_names:
            for i in range(3):
                if tgt == before_names[i]:
                    state["active_target"] = after_names[i]
                    log.info("Hot-plug: routing target follows its role: '%s' -> '%s'",
                             tgt, after_names[i])
                    break
        # The per-role measurements (op, LUID, index, IP) still describe the
        # adapters from before the change until the radar's next pass.  Nothing
        # that acts on them — the sentinel, the guard — may use them until then.
        state["radar_passes"] = 0
        for key in ("wifi", "eth", "usb"):
            new_mac = after_macs.get(key, "")
            old_mac = _role_mac_seen.get(key, "")
            if new_mac and old_mac and new_mac != old_mac:
                # A different physical adapter now fills this role.  Nothing
                # measured about the previous one applies to it.
                _reset_link_state(key, forget_failures=True)
                state[f"{key}_ssid"] = ""
                _escaped_from.pop(key, None)
                log.info("Hot-plug: %s role now held by a different adapter "
                         "(%s -> %s) – its record starts fresh", key, old_mac, new_mac)
            if new_mac:
                _role_mac_seen[key] = new_mac
    USB_IS_WIFI = _usb_role_is_wifi()

    if after_names != before_names:
        # The guard keys its temporary route blocks by adapter name, so a block
        # placed under an old name would never be found to lift.  Lift them all
        # now; the guard re-places one within seconds if it is still needed.
        _release_all_guard_blocks()
        log.info("Hot-plug: roles updated  wifi:'%s'->'%s'  eth:'%s'->'%s'  usb:'%s'->'%s'",
                 before_names[0], after_names[0], before_names[1], after_names[1],
                 before_names[2], after_names[2])
    # What gets switched off at exit has changed with the hardware, and the
    # deadman has to know before it can ever be needed.
    _record_adapters_we_are_disabling()
    _plant_deadman(reason="roles changed")
    if hw_changed:
        # New hardware arrives with IPv6 on — see _take_ipv6_off_managed.
        _take_ipv6_off_managed()
    return True


def _release_all_guard_blocks() -> None:
    with state_lock:
        luids = [state["wifi_luid"], state["eth_luid"], state["usb_luid"]]
    for luid in luids:
        if luid:
            _set_disable_default_routes(luid, False)
    _guard_blocks.clear()
    _hijack_strikes.clear()


def hotplug_thread() -> None:
    global _winrt_ssid_cache
    log.info("Hot-plug thread started (2s scan)")
    known = _live_sig() or set()
    idle  = 0
    stray = 0                 # scans in a row with traffic on an unmanaged adapter
    forced_n, next_force = 0, 0.0
    while not stop_event.is_set():
        try:
            if stop_event.wait(2.0):
                break
            now_macs = _live_sig()
            if now_macs is None:
                continue                  # enumeration failed; try again next pass
            arrived  = now_macs - known
            departed = known - now_macs
            known    = now_macs

            with _pending_lock:
                pending = set(_pending_reenable)

            # Nothing changed and nothing is waiting to be switched on: do no
            # work at all.  A HUD that runs all day should be quiet all day.
            # An arrival is handled at once (above: `arrived`); something still
            # pending is otherwise re-checked every ~10s, not every few seconds
            # for the whole session.
            #
            # And if no inventory has succeeded yet this session — PowerShell
            # failed at launch — keep retrying, every ~30s.  Waiting for an
            # adapter to come or go first meant a whole session with no roles:
            # nothing switched off at exit, and a deadman with nothing to undo.
            # The safety net.  If Windows is sending traffic out of an adapter
            # that fills no role ("Online via another adapter"), then whatever
            # the arrival detection above concluded, the roles are wrong: a
            # phone was plugged in and its tile never appeared.  Take a fresh
            # inventory — after 6s of it, then every 30s, then every 5 minutes
            # so an adapter that can never have a role (a VPN) costs nothing.
            with state_lock:
                owner   = state["route_owner_idx"]
                managed = {state["wifi_idx"], state["eth_idx"], state["usb_idx"]}
                measured = state["radar_passes"] > 0
            stray = stray + 1 if (measured and owner and owner not in managed) else 0
            if not stray:
                forced_n = 0
            force = stray >= 3 and time.monotonic() >= next_force
            if force:
                forced_n += 1
                next_force = time.monotonic() + (30.0 if forced_n <= 3 else 300.0)
                log.info("Hot-plug: traffic is leaving through an adapter with no "
                         "tile (ifindex=%d) – taking a fresh inventory", owner)

            retry_roles = (not _RUNTIME_ROLES) or force
            if not arrived and not departed:
                idle += 1
                due = (pending and idle >= 5) or (retry_roles and idle >= 15) or force
                if not due:
                    continue
            idle = 0

            with _hotplug_lock:
                if arrived:
                    log.info("Hot-plug: %d adapter(s) appeared (%s)",
                             len(arrived), ", ".join(sorted(arrived)))
                if departed:
                    log.info("Hot-plug: %d adapter(s) removed (%s)",
                             len(departed), ", ".join(sorted(departed)))

                # An iPhone will not present a network adapter until its helper
                # service has talked to it, so poke that first — otherwise the
                # inventory below is looking for something that cannot be there.
                if arrived and (_load_cfg().get("tether_kind") or "").lower() == "apple":
                    _ps("$svc = Get-Service 'Apple Mobile Device Service' "
                        "-EA SilentlyContinue; if ($svc -and $svc.Status -ne 'Running') "
                        "{ Start-Service 'Apple Mobile Device Service' -EA SilentlyContinue }",
                        timeout=15)
                    time.sleep(1.0)

                changed = _enable_pending_adapters()
                if arrived or departed or changed or retry_roles:
                    changed = _rediscover_roles_live() or changed

                if changed and arrived and "eth" in _RUNTIME_ROLES:
                    # A tether arrives with no lease of its own; asking for one
                    # now saves the several seconds Windows would otherwise take
                    # to notice, which is most of the perceived delay.
                    threading.Thread(target=_renew_dhcp, args=(ETH_NAME,),
                                     daemon=True).start()
                if changed:
                    with _nla_lock:
                        _nla_cache.clear()
                    with _winrt_ssid_lock:
                        _winrt_ssid_cache = (0.0, {})
        except Exception as ex:
            log.error("hotplug_thread error: %s", ex)
            time.sleep(3)
    log.info("Hot-plug thread stopped")

# ═══════════════════════════════════════════════════════════════
#  UI HELPERS (unchanged)
# ═══════════════════════════════════════════════════════════════
current_pal: dict = {}

def _is_offline(loss: float, hist_n: int) -> bool:
    """Genuinely no path out — as opposed to not enough evidence yet.

    Both halves matter.  The loss percentage alone is computed over whatever
    happens to be in the probe history, and that history is emptied every time
    a link bounces, so one missed probe immediately afterwards is "100% loss"
    off a sample of one.  Requiring a quorum is the difference between a red
    tile that means something and a red tile that flickers on every hiccup.
    """
    return loss >= OFFLINE_LOSS_PCT and hist_n >= OFFLINE_MIN_PROBES


def _call_verdict(rtt: float, jit: float, loss: float, samples_seen: bool,
                  hist_n: int = 10 ** 6) -> tuple[str, str]:
    """(badge, word).

    badge goes on the tile and is empty unless there is a problem worth
    interrupting the user for.  It stays fine-grained, because the tile is
    where a user goes to find out WHICH fault they have.

    word goes on the hover card, and is deliberately coarser: four states and
    nothing else.  The card is read at a glance while deciding whether to
    switch links, and at that moment "Dropping" and "Unsteady" call for the
    same action, so they collapse into one word.  The graded compliments —
    Great / Good / Fair — collapsed too: three shades of "fine" invite the
    user to worry about a link that is working, and the live throughput on
    the tile already says how well it is working, in a real number.
    """
    if _is_offline(loss, hist_n):
        return "Offline", "No internet"
    if not samples_seen or rtt <= 0:
        return "", "Checking"
    tune = _TUNE
    if loss > tune["call_loss_pct"]:
        return "Dropping", "Unstable"
    if jit > tune["call_jitter_ms"]:
        return "Unsteady", "Unstable"
    if rtt > tune["call_latency_ms"]:
        return "Slow", "Slow"
    return "", "Stable"


# ── Health levels ───────────────────────────────────────────────
#
# The three things a tile can be, in the order they take precedence:
#
#   down    the probes are not coming back at all.  This is the ONLY state
#           that earns red, and it means what it says.
#   warn    reachable, but measurably poor for a call — amber, and only after
#           the condition has held for BADGE_SUSTAIN_SECS.  Latency on a
#           mobile line swings between 70ms and 190ms from one second to the
#           next; flagging the instant it crosses a line turns the HUD into a
#           strobe that is telling the truth and still useless.
#   wait    up, reachable, but still serving its qualification and with no
#           traffic to report yet.  Neutral grey — "not yet promoted to
#           preferred" is a fact about the ROUTER's opinion of a link, not a
#           fault, and the user has no reason to see it in red.  A link that
#           is carrying real traffic is never in this state, however long its
#           audition has left to run: the number is better information than
#           the word.
#   ok      working.
HEALTH_DOWN, HEALTH_WARN, HEALTH_WAIT, HEALTH_OK = "down", "warn", "wait", "ok"


def _health_level(loss: float, hist_n: int, badge: str,
                  waiting: bool = False) -> str:
    if _is_offline(loss, hist_n):
        return HEALTH_DOWN
    if badge:
        return HEALTH_WARN
    if waiting:
        return HEALTH_WAIT
    return HEALTH_OK


def _health_color(level: str, active: bool, pal: dict) -> str:
    if level == HEALTH_DOWN:
        return pal["err"]
    if level == HEALTH_WARN:
        return pal["warn"]
    if level == HEALTH_WAIT:
        return pal["dim"]
    return pal["spd"] if active else pal["ready"]


def _speed_text(dl: float, ul: float) -> str:
    """The traffic half of a tile, or "" when nothing is moving."""
    mx = max(dl, ul)
    if mx < NOISE_GATE:
        return ""
    arrow = "↓" if dl >= ul else "↑"
    # Megabits per second, written short: "0.4 Mb", "37.8 Mb", "1.2 Gb".
    # Lower-case b on purpose — these are bits, and "MB" would claim bytes,
    # a figure eight times smaller than what is being shown.
    if mx >= 1000:
        s = f"{mx / 1000:.1f} Gb"
    else:
        s = f"{max(mx, 0.1):.1f} Mb"
    return f"{s} {arrow}"


def _tile_status(dl: float, ul: float, level: str, badge: str,
                 verifying: bool, active: bool) -> str:
    """The right-hand half of a tile label: what this link is doing.

    Traffic wins when there is traffic, because a live number is the most
    informative thing the tile can carry.  Otherwise it falls back to a word,
    and the words are chosen so that none of them can be misread as a fault
    when there isn't one.
    """
    if level == HEALTH_DOWN:
        return "No internet"
    spd = _speed_text(dl, ul)
    # A poor link is said with the amber colour and the caution sign alone.
    # The words that used to follow it (Slow / Unsteady / Dropping) live on
    # the hover card, for whoever wants to know which fault it is.
    warn = "  ⚠" if badge else ""
    if spd:
        return spd + warn
    if verifying and not badge:
        return "Verifying"
    return ("Connected" if active else "Ready") + warn

# ═══════════════════════════════════════════════════════════════
#  SAFE EXIT PROTOCOL (includes location revert)
# ═══════════════════════════════════════════════════════════════
def _tether_stop_ps() -> str:
    """Shut down the phone-tether helper, if this machine has one.

    Only ever touches a service that is actually installed, and only the one
    matching the phone that is actually plugged in.  An Android tether has no
    such helper — it is pure RNDIS and needs nothing — so this returns an empty
    string and nothing is stopped.
    """
    # Deliberately does nothing for an iPhone any more.
    #
    # Stopping Apple Mobile Device Service on exit costs nothing while the HUD
    # is running and breaks the phone while it is not: the tether adapter only
    # exists once that service has handshaked, so a machine left with it
    # stopped shows no network at all when you plug the phone in, whether or
    # not this program is involved.  Disabling the adapter — which the cleanup
    # already does — is what actually stops the LEDs and the charging chatter,
    # and it is reversible in a way that a dead service on somebody else's
    # schedule is not.
    return ""


def _tether_start_ps() -> str:
    """Bring the phone-tether helper up before we need it.

    An iPhone is not RNDIS.  Windows only enumerates 'Apple Mobile Device
    Ethernet' once the Apple Mobile Device Service has handshaked with the
    phone, so if that service is stopped — or set to Manual and never
    triggered — plugging the cable in produces a USB device and no network
    adapter.  Starting it, and making sure it can start, is the difference
    between the tether appearing on the first plug and appearing on the fourth.
    """
    kind = (_load_cfg().get("tether_kind") or "").lower()
    if kind == "apple":
        return ("; $svc = Get-Service 'Apple Mobile Device Service' "
                "-EA SilentlyContinue; "
                "if ($svc) { "
                "  if ($svc.StartType -eq 'Disabled') { "
                "    Set-Service 'Apple Mobile Device Service' -StartupType Automatic "
                "-EA SilentlyContinue }; "
                "  if ($svc.Status -ne 'Running') { "
                "    Start-Service 'Apple Mobile Device Service' -EA SilentlyContinue } }")
    return ""


def _exit_disable_macs() -> list[str]:
    """The adapters the exit tidy-up switches off, by MAC.

    The spare and the cable line — but only when they are a USB dongle or a
    phone tether, which is what switching off on exit is FOR: their LEDs and
    the phone's charging chatter.  A built-in Ethernet port in the cable slot
    used to be switched off too, so after closing the tool the laptop's own
    network socket was dead until the tool was run again — and permanently, for
    anyone who closed it and then deleted it as the README describes.

    Anything still waiting to be switched back on from an earlier session stays
    on the list, so it is not forgotten just because a different device holds
    its role today.
    """
    macs: set[str] = set()
    for role in ("usb", "eth"):
        a = _RUNTIME_ROLES.get(role)
        if not a:
            continue
        mac = _norm_mac(str(a.get("mac") or ""))
        if mac and (a.get("usb") or _tether_kind(str(a.get("desc") or ""))):
            macs.add(mac)
    with _pending_lock:
        macs |= set(_pending_reenable)
    return sorted(macs)


def _managed_macs() -> list[str]:
    """Every adapter currently filling a role: the ones whose metrics, default
    routes and IPv6 binding this program changes."""
    return sorted({m for m in (_norm_mac(str(a.get("mac") or ""))
                               for a in _RUNTIME_ROLES.values()) if m})


def _record_adapters_we_are_disabling() -> None:
    """Write down which NICs are about to be switched off.

    This is the other half of the USB fix.  On exit the tool disables the dongle
    and the tether so the LEDs stop blinking; the next launch reads this list and
    switches exactly those back on -- by MAC, so it works even though a disabled
    adapter is invisible to the normal enumeration.  Only devices this tool
    disabled are ever re-enabled, so anything you switched off yourself stays off.

    Written whenever the answer changes — at launch, and on every hot-plug role
    change — because the deadman can fire at any moment and the next launch
    must be able to undo whatever it did.
    """
    try:
        macs = _exit_disable_macs()
        if not _cfg_update(lambda c: c.__setitem__("disabled_by_hud", macs)):
            return                       # unchanged, and already on disk
        if macs:
            log.info("Recorded for re-enable on next launch: %s", ", ".join(macs))
        else:
            log.info("No adapter will be switched off at exit (no USB dongle or "
                     "tether in a role)")
    except Exception as ex:
        log.error("Could not record adapters for re-enable: %s", ex)


def _restore_ps(include_location: bool, include_routes: bool = False) -> str:
    """PowerShell that undoes this program's changes, then switches off the
    dongle and tether.  Shared by the graceful exit and the deadman so the two
    can never drift apart again.

    Everything is addressed by MAC and every adapter is passed as an object —
    no adapter name is ever spliced into the command.  Names are what changes
    under us (a rename, a re-plug as "Ethernet 3"), and as text they are also
    what an attacker who can name a device would use to inject a command.

    Two things the old version got wrong, both silently:
      * `-AutomaticMetric $true` does not bind — the parameter is an enum
        (Enabled / Disabled) and PowerShell refuses a Boolean for it — so the
        metric reset in both exit paths never ran at all.
      * Only Wi-Fi's metric was reset, and nothing reset IgnoreDefaultRoutes,
        so a crash while the guard was briefly blocking a link left that link
        unable to carry a default route after the program was gone.
    """
    # Put back what was there, not a blanket default: a metric the user had set
    # by hand goes back to that number, and IPv6 is switched on again only on
    # the adapters where THIS program switched it off (recorded on disk, so it
    # survives a crash or a power cut).
    manual: dict[str, int] = {}
    for role, a in _RUNTIME_ROLES.items():
        mac = _norm_mac(str(a.get("mac") or ""))
        val = _user_manual_metric(state.get(f"{role}_luid") or 0)
        if mac and val is not None:
            manual[mac] = int(val)
    v6 = _mac_list(_load_cfg().get("ipv6_off_by_hud"))
    parts = [
        "$managed = " + _mac_array_ps(_managed_macs()),
        "$off = " + _mac_array_ps(_exit_disable_macs()),
        "$v6 = " + _mac_array_ps(v6),
        "$mm = @{" + "; ".join(f"'{m}'={v}" for m, v in sorted(manual.items())) + "}",
        "$all = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)",
        "$b6 = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue)",
        "foreach ($a in $all) { $m = " + _PS_MAC_OF_A + "; "
        "if ($managed -contains $m) { "
        "if ($mm.ContainsKey($m)) { "
        "Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
        "-InterfaceMetric $mm[$m] -IgnoreDefaultRoutes Disabled -ErrorAction SilentlyContinue "
        "} else { "
        "Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
        "-AutomaticMetric Enabled -IgnoreDefaultRoutes Disabled -ErrorAction SilentlyContinue }"
        + ("; Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 "
           "-AutomaticMetric Enabled -IgnoreDefaultRoutes Disabled -ErrorAction SilentlyContinue"
           if _IPV6_FOLLOW[0] else "") + " }; "
        "if ($v6 -contains $m) { $n = [string]$a.Name; "
        "$b6 | Where-Object { $_.Name -eq $n } | "
        "Enable-NetAdapterBinding -ErrorAction SilentlyContinue } }",
    ]
    if include_routes:
        # The default-route metrics this program pinned (1 / 9000), put back.
        # The graceful exit does this natively (_restore_route_metrics); the
        # deadman has only this.  Numbers only — nothing here is text.
        with _route_pin_lock:
            saved = sorted(_route_metric_prev.items())
        for (_luid, ifindex), metric in saved:
            parts.append(f"Set-NetRoute -DestinationPrefix '0.0.0.0/0' "
                         f"-InterfaceIndex {int(ifindex)} -RouteMetric {int(metric)} "
                         f"-ErrorAction SilentlyContinue")
    if include_location:
        loc = _location_restore_ps()
        if loc:
            parts.append(loc)
    stop = _tether_stop_ps().lstrip("; ").strip()
    if stop:
        parts.append(stop)
    parts.append(
        "foreach ($a in $all) { $m = " + _PS_MAC_OF_A + "; if ($off -contains $m) { "
        "$a | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue } }")
    return "; ".join(parts)


# ── The deadman ────────────────────────────────────────────────────────
# A PowerShell process that waits for this one to exit and then puts the
# machine back, for the case where this process is killed and never gets to
# do it itself.
#
# Passed inline with -Command.  It used to be written to %TEMP% as a .ps1 and
# run with -ExecutionPolicy Bypass, which was both the single most malware-like
# thing in the program and a privilege-escalation hole: %TEMP% is writable by
# every unelevated process the user runs, so anything could replace the file
# between being written and being run, and its contents then ran as admin.
#
# Re-armed whenever what it must undo changes (roles, location), because it
# captures that at launch; and stood down after a clean exit, which has already
# done its work.
_deadman: dict = {"proc": None, "armed": False, "body": None}
_deadman_lock = threading.Lock()

_DETACHED_PROCESS         = 0x00000008
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def _plant_deadman(reason: str = "") -> None:
    if not _IS_ADMIN or stop_event.is_set():
        return
    with _deadman_lock:
        if not _deadman["armed"]:
            return                 # _power_up arms it; nothing to replace yet
        body = _restore_ps(include_location=True, include_routes=True)
        cur = _deadman["proc"]
        if body == _deadman.get("body") and cur is not None and cur.poll() is None:
            return                 # the one already watching carries this plan
        cmd = (f"Wait-Process -Id {os.getpid()} -ErrorAction SilentlyContinue; "
               + body)
        proc = None
        # Breakaway first, so a launcher that runs this program inside a job
        # object cannot take the deadman down with it.  A job that forbids
        # breakaway rejects the flag outright, hence the plain retry.
        #
        # CREATE_NO_WINDOW, never DETACHED_PROCESS.  PowerShell given no console
        # at all exits at once with code 0, having run nothing — measured: the
        # deadman this program believed it had armed was gone within a second
        # of every launch, and a killed HUD left its metrics, its IPv6 changes
        # and its route pins behind.  A hidden console is enough for it to run,
        # and it still outlives this process.  And it is now CHECKED: a deadman
        # that is not running a moment after it was started is not one.
        for flags in (_CREATE_NO_WINDOW | _CREATE_BREAKAWAY_FROM_JOB, _CREATE_NO_WINDOW):
            try:
                cand = subprocess.Popen(_ps_argv(cmd), creationflags=flags,
                                        stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
            except OSError as ex:
                log.debug("Deadman launch with flags=0x%X failed: %s", flags, ex)
                continue
            try:
                rc = cand.wait(timeout=1.0)
                log.debug("Deadman started with flags=0x%X exited at once (rc=%s)",
                          flags, rc)
            except subprocess.TimeoutExpired:
                proc = cand            # still there: it is waiting on us
                break
        if proc is None:
            log.error("Deadman could not be armed (%s) – if this process is "
                      "killed, adapters will not be tidied up", reason or "?")
            return
        old, _deadman["proc"] = _deadman["proc"], proc
        _deadman["body"] = body
        log.info("Deadman armed (pid %d)%s", proc.pid, f" – {reason}" if reason else "")
    # The new one is already watching before the old one is stood down, so
    # there is no moment with no deadman at all.
    _stop_deadman_proc(old)


def _stop_deadman_proc(proc) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
    except Exception as ex:
        log.debug("Could not stop old deadman: %s", ex)


def _disarm_deadman() -> None:
    with _deadman_lock:
        _deadman["armed"] = False
        _deadman["body"] = None
        proc, _deadman["proc"] = _deadman["proc"], None
    _stop_deadman_proc(proc)


def _stop_workers(timeout: float = 4.0) -> None:
    """Stop everything that writes to the routing table, and wait for it.

    Setting the stop flag alone is not enough.  The guard was routinely in the
    middle of a pass when cleanup began, and re-pinned the route metrics a few
    milliseconds after cleanup had restored them — visible in the log as
    "Route metric: ... [ACTIVE]" between "Graceful cleanup starting" and
    "Route guard thread stopped" — so the machine was left with this program's
    metrics and nothing running to manage them.
    """
    stop_event.set()
    deadline = time.monotonic() + timeout
    me = threading.current_thread()
    for name in ("route_guard", "sentinel", "speed"):
        t = _thread_registry.get(name)
        if t is not None and t is not me and t.is_alive():
            t.join(max(0.0, deadline - time.monotonic()))
    # Power-up, if the user closes within the first seconds: its PowerShell
    # call takes IPv6 off the managed adapters, and must not land after the
    # restore has put it back — with the deadman stood down there would be
    # nothing left to undo it.  Bounded by that call's own timeout.
    pu = _thread_registry.get("power_up")
    if pu is not None and pu is not me and pu.is_alive():
        log.info("Cleanup: waiting for the start-up adapter changes to finish")
        pu.join(25.0)
    # A switch already in flight finishes before the table is put back.
    while time.monotonic() < deadline:
        with state_lock:
            if not state["route_applying"]:
                return
        time.sleep(0.05)
    log.warning("Cleanup: a route change was still in flight after %.0fs – "
                "restoring anyway", timeout)


_cleanup_once = threading.Lock()


def _run_graceful_cleanup() -> None:
    if not _cleanup_once.acquire(blocking=False):
        return                     # already running (✕ and a window close)
    try:
        log.info("Graceful cleanup starting.")
        _stop_workers()
        _stop_ssid_watch()
        with state_lock:
            cleanup_luids = [state["wifi_luid"], state["eth_luid"], state["usb_luid"]]
        # Route metrics first: they were taken from the forwarding table by
        # LUID, and the table is easier to match while the interfaces are still
        # in the state we left them in.
        _restore_route_metrics()
        for luid in cleanup_luids:
            if luid:
                _set_disable_default_routes(luid, False)
                # Hand the metric back to Windows through the same API used to
                # take it.  A PowerShell call addressing adapters by alias is not
                # a substitute — aliases are exactly what cannot be trusted here.
                _restore_automatic_metric(luid)
        _release_ipv6(list(_v6_prev), final=True)
        _record_adapters_we_are_disabling()
        # "exit 0" last, so a zero exit code means the script ran to its end
        # rather than being cut off by the timeout.
        finished = _ps(_restore_ps(include_location=False) + "; exit 0", timeout=30)
        restore_location_on_exit()      # revert location if we turned it on
        if finished:
            # IPv6 is back on every adapter that was here to receive it.  One
            # that is unplugged right now stays on the list for next time.
            here = _live_mac_set()
            if here is not None:
                _cfg_update(lambda c: c.__setitem__(
                    "ipv6_off_by_hud",
                    [m for m in _mac_list(c.get("ipv6_off_by_hud")) if m not in here]))
            # Everything the deadman would do has been done.  Letting it run
            # anyway repeats the work against a machine that has moved on.
            _disarm_deadman()
            log.info("Graceful cleanup complete.")
        else:
            log.warning("Graceful cleanup: the adapter tidy-up did not finish – "
                        "leaving the deadman armed to complete it")
    except Exception as ex:
        log.error("Cleanup error: %s", ex, exc_info=True)


def on_closing() -> None:
    stop_event.set()
    _run_graceful_cleanup()
    log.info("SpareNet shutting down.")
    try:
        root.destroy()
    except Exception:
        pass
    os._exit(0)


def _take_ipv6_off_managed(extra_ps: str = "") -> None:
    """Enable any managed adapter that is switched off, and take IPv6 off the
    adapters we route — remembering exactly which ones we changed.

    Everything this program steers is IPv4.  Windows prefers IPv6 when a link
    offers it (phone tethers nearly always do), so an adapter left with IPv6
    carries traffic no matter what the IPv4 metrics say.  This used to run
    once, at launch: a phone plugged in afterwards kept IPv6 and quietly took
    the traffic while the HUD showed another link as active.  It now also runs
    on every hot-plug role change.

    The MACs actually changed are written to the config so exit — or the next
    launch, after a crash — re-enables IPv6 on those and only those, instead
    of switching it on for adapters where the user had it off.
    """
    managed = _managed_macs()
    if not managed or stop_event.is_set():
        return
    if _IPV6_FOLLOW[0]:
        # IPv6 stays on and is steered (see _steer_ipv6).  Switch on any
        # managed adapter that is off, and give IPv6 back to any adapter an
        # earlier session — in the other mode, or one that crashed — took it
        # from.
        owed = [m for m in _mac_list(_load_cfg().get("ipv6_off_by_hud")) if m in managed]
        rows = _ps_json(
            "$managed = " + _mac_array_ps(managed) + "; $v6 = " + _mac_array_ps(owed) + "; "
            "$all = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
            "Where-Object { $a = $_; $managed -contains " + _PS_MAC_OF_A + " }); "
            "foreach ($a in $all) { if ([string]$a.Status -eq 'Disabled') { "
            "$a | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue } }; "
            "$b6 = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue); "
            "foreach ($a in $all) { $m = " + _PS_MAC_OF_A + "; if ($v6 -contains $m) { "
            "$n = [string]$a.Name; $b6 | Where-Object { $_.Name -eq $n } | "
            "Enable-NetAdapterBinding -ErrorAction SilentlyContinue } }"
            + extra_ps + "; [pscustomobject]@{ok=1} | ConvertTo-Json -Compress",
            timeout=25,
        )
        if rows and "ok" in rows[0] and owed:
            log.info("IPv6 given back (now steered, not switched off): %s", ", ".join(owed))
            _cfg_update(lambda c: c.__setitem__(
                "ipv6_off_by_hud",
                [m for m in _mac_list(c.get("ipv6_off_by_hud")) if m not in owed]))
            _plant_deadman(reason="IPv6 record")
        return
    # By MAC and by object, like the exit path.
    rows = _ps_json(
        "$managed = " + _mac_array_ps(managed) + "; "
        "$all = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
        "Where-Object { $a = $_; $managed -contains " + _PS_MAC_OF_A + " }); "
        "foreach ($a in $all) { if ([string]$a.Status -eq 'Disabled') { "
        "$a | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue } }; "
        "$names = @($all | ForEach-Object { [string]$_.Name }); "
        "$hit = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | "
        "Where-Object { ($names -contains $_.Name) -and $_.Enabled }); "
        "$hn = @($hit | ForEach-Object { [string]$_.Name }); "
        "$hit | Disable-NetAdapterBinding -ErrorAction SilentlyContinue | Out-Null"
        + extra_ps + "; "
        "$macs = @($all | Where-Object { $hn -contains [string]$_.Name } | "
        "ForEach-Object { $a = $_; " + _PS_MAC_OF_A + " }); "
        "[pscustomobject]@{ok=1; macs=@($macs)} | ConvertTo-Json -Compress",
        timeout=25,
    )
    payload = rows[0] if rows else None
    if isinstance(payload, dict) and "ok" in payload:
        got = payload.get("macs") or []
        changed = _mac_list([got] if isinstance(got, str) else got)
    else:
        # The answer was lost.  Assume every managed adapter was changed: a
        # needless re-enable at exit is harmless, a missed one leaves an
        # adapter without IPv6 after the program has gone.
        log.warning("IPv6: could not confirm which adapters were changed – all "
                    "managed adapters will have IPv6 re-enabled at exit")
        changed = list(managed)
    if changed:
        log.info("IPv6 taken off for this session: %s", ", ".join(changed))
    _cfg_update(lambda c: c.__setitem__(
        "ipv6_off_by_hud",
        sorted(set(_mac_list(c.get("ipv6_off_by_hud"))) | set(changed))))
    # The deadman carries the list it must undo, so it has to see the new one.
    _plant_deadman(reason="IPv6 record")


def _power_up() -> None:
    """Bring the managed adapters up, and arm the deadman that puts them back.

    Lives at module scope rather than inside create_ui because it touches no
    widget: it is the hardware half of startup, and the only reason it was ever
    nested was that the thread which runs it is started from there.
    """
    # The deadman fires even if this process is killed outright, so the
    # re-enable list has to be on disk *before* it can ever run.
    _record_adapters_we_are_disabling()
    with _deadman_lock:
        _deadman["armed"] = True
    _plant_deadman(reason="launch")
    if stop_event.is_set():
        return

    _take_ipv6_off_managed(_tether_start_ps())
    if stop_event.wait(3):
        return
    if "eth" in _RUNTIME_ROLES:
        _renew_dhcp(ETH_NAME, timeout=12)
    if stop_event.wait(2):
        return

    # State plainly whether the hardware came back, so an adapter that failed
    # to power on appears in the log instead of being silently absent.
    try:
        snap = snapshot_adapters()
        for role, name in (("wifi", WIFI_NAME), ("eth", ETH_NAME), ("usb", USB_NAME)):
            label = _slot_label(role)        # the same word the tile shows
            if role not in _RUNTIME_ROLES:
                log.info("Power-up check: %-5s no adapter for this role right now", label)
            elif name in snap:
                op = snap[name][0]
                log.info("Power-up check: %-5s '%s' OperStatus=%d (%s)",
                         label, name, op, "UP" if op == 1 else "not up")
            else:
                log.warning("Power-up check: %-5s '%s' NOT PRESENT – it is "
                            "probably still disabled in Device Manager",
                            label, name)
    except Exception as ex:
        log.debug("Power-up check failed: %s", ex)

    if not stop_event.is_set():
        with state_lock:
            tgt = state["active_target"]
        _apply_route_async(tgt, reason="power-up")


# ═══════════════════════════════════════════════════════════════
#  PRESENTATION HELPERS
#
#  Everything here was nested inside create_ui and closed over nothing, which
#  meant a thousand-line function was carrying code that had no reason to be
#  in it.  Out here each one is independently testable.
# ═══════════════════════════════════════════════════════════════
def _palette(dark: bool) -> dict:
    """Every colour the HUD uses, for one Windows theme.

    Both themes live here and nowhere else.  An earlier build had the hover
    card hardcoded to a light grey and the close button to "dark red", so half
    the chrome ignored the system theme and a dark-mode desktop got a glaring
    white tooltip.
    """
    if dark:
        return {
            "bg": "#1C1C1C", "act": "#16385B", "idl": "#2D2D2D",
            "ready": "#4CAF50", "spd": "#66B2FF", "err": "#FF6B6B",
            "warn": "#FFB454", "fg": "#FFFFFF", "grip": "#3C3C3C",
            "dim": "#909090", "edge": "#4A4A4A", "edge_act": "#4C8DD9",
            "card": "#242424", "card_fg": "#EDEDED", "card_line": "#4A4A4A",
            "btn": "#3A3A3A", "btn_fg": "#E8E8E8", "close": "#A33131",
        }
    return {
        "bg": "#F3F3F3", "act": "#DCEAFC", "idl": "#FFFFFF",
        "ready": "#1F7A3D", "spd": "#0067C0", "err": "#C42B1C",
        "warn": "#9A6100", "fg": "#101010", "grip": "#C7C7C7",
        "dim": "#5E5E5E", "edge": "#C9C9C9", "edge_act": "#0067C0",
        "card": "#FFFFFF", "card_fg": "#1A1A1A", "card_line": "#CCCCCC",
        "btn": "#E6E6E6", "btn_fg": "#1A1A1A", "close": "#C42B1C",
    }


def _elide(s: str, fnt: font.Font, px: int) -> str:
    """Trim `s` until it fits `px`, ending in an ellipsis if anything went."""
    if px <= 0:
        return ""
    if fnt.measure(s) <= px:
        return s
    while s and fnt.measure(s + "…") > px:
        s = s[:-1]
    return (s + "…") if s else ""


TILE_ICON_PX = 22        # the kind icon on a tile; the pill keeps ICON_PX


def _draw_icon(cv: tk.Canvas, kind: str, color: str, bg: str,
               px: int = ICON_PX) -> None:
    """Paint the little hardware glyph for one link kind onto a canvas."""
    cv.delete("all")
    cv.configure(bg=bg)
    n = float(px)
    k = 1.0 if px < 18 else 1.4          # keep strokes in proportion when larger
    if kind == "wifi":
        cx, cy = n / 2.0, n - 2.0 * k
        for r in (n * 0.48, n * 0.30):
            cv.create_arc(cx - r, cy - r, cx + r, cy + r,
                          start=35, extent=110, style="arc",
                          outline=color, width=1.6 * k)
        d = 1.4 * k
        cv.create_oval(cx - d, cy - d, cx + d, cy + d,
                       fill=color, outline=color)
    elif kind == "eth":
        # A network cable's plug: body, latch, and three pins.
        cv.create_rectangle(2, n * 0.34, n - 2, n - 2.5,
                            outline=color, width=1.4 * k)
        cv.create_rectangle(n * 0.36, n * 0.10, n * 0.64, n * 0.34,
                            outline=color, width=1.4 * k)
        for x in (n * 0.32, n * 0.50, n * 0.68):
            cv.create_line(x, n - 2.5, x, n - 2.5 - n * 0.22, fill=color,
                           width=1.2 * k)
    else:
        # A phone, because this link is a tether.
        cv.create_rectangle(n * 0.24, 1.5, n * 0.76, n - 1.5,
                            outline=color, width=1.4)
        cv.create_line(n * 0.40, n - 3.5, n * 0.60, n - 3.5,
                       fill=color, width=1.4)


# Eight unit vectors at 45 degrees, spelled out rather than derived, so that
# drawing a gear does not drag the math module into a file that has so far had
# no use for it.
_GEAR_DIRS = ((1.0, 0.0), (0.7071, 0.7071), (0.0, 1.0), (-0.7071, 0.7071),
              (-1.0, 0.0), (-0.7071, -0.7071), (0.0, -1.0), (0.7071, -0.7071))


def _draw_gear(cv: tk.Canvas, color: str, bg: str, px: int = ICON_PX) -> None:
    """The settings glyph, drawn rather than typed — same reasoning as
    _draw_icon.

    U+2699 GEAR is the obvious answer and an unreliable one here.  It lives in
    Segoe UI Symbol on Windows 10 and Segoe Fluent Icons on 11, several Tk
    builds substitute the colour-emoji form and render it at the wrong weight
    and baseline, and where neither font resolves it the user gets a tofu box
    that is indistinguishable from a bug.  Ten lines of geometry always draw,
    always sit on the pixel grid, and can be tinted to carry the fact that a
    non-default profile is running — which a glyph in a fixed font colour
    could not do.
    """
    cv.delete("all")
    cv.configure(bg=bg)
    n = float(px)
    c = n / 2.0
    r = n * 0.29
    w = 1.5 if px < 18 else 2.0      # keep the stroke in proportion when larger
    for dx, dy in _GEAR_DIRS:
        cv.create_line(c + dx * r * 1.20, c + dy * r * 1.20,
                       c + dx * r * 1.78, c + dy * r * 1.78,
                       fill=color, width=w)
    cv.create_oval(c - r, c - r, c + r, c + r, outline=color, width=w)
    cv.create_oval(c - r * 0.36, c - r * 0.36, c + r * 0.36, c + r * 0.36,
                   fill=color, outline=color)


# ═══════════════════════════════════════════════════════════════
#  MAIN UI
# ═══════════════════════════════════════════════════════════════
def create_ui() -> None:
    global root
    root = tk.Tk()
    root.protocol("WM_DELETE_WINDOW", on_closing)

    # Location is deliberately NOT touched here.  GetConnectedSsid answers
    # without it, so the privacy setting is only ever changed if that route
    # comes up empty — see _scan_all_ssids.

    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.attributes("-alpha", HUD_ALPHA_IDLE)

    # Two frames, not one.  `fr` is the grab border: GRIP_PX of bare colour on
    # every side that belongs to nothing except dragging.  `body` carries the
    # controls and never reaches the window edge, so there is always somewhere
    # to pick the HUD up that is not also a button that switches a route.
    fr = tk.Frame(root, bd=0, highlightthickness=0)
    fr.pack(fill="both", expand=True)

    body = tk.Frame(fr, bd=0, highlightthickness=0)
    body.pack(fill="both", expand=True, padx=GRIP_PX, pady=GRIP_PX)

    f_b    = font.Font(family="Segoe UI", size=9, weight="bold")
    f_tag  = font.Font(family="Segoe UI", size=8, weight="bold")
    f_ssid = font.Font(family="Segoe UI", size=10, weight="bold")
    f_ctl  = font.Font(family="Segoe UI", size=8, weight="bold")
    # The only non-bold face in the HUD.  Everything on the HUD itself is a
    # label read at a glance and earns its weight; the profile panel is the one
    # surface with prose on it, and prose set entirely in bold is a shout.
    # The profile panel's own three faces.  It is the one surface in the HUD
    # with prose on it rather than glanceable labels, and it is read at rest
    # instead of out of the corner of an eye, so it can afford a point or two
    # over the chrome without the HUD itself growing at all.
    f_mhead = font.Font(family="Segoe UI", size=9,  weight="bold")
    f_mname = font.Font(family="Segoe UI", size=10, weight="bold")
    f_msub  = font.Font(family="Segoe UI", size=9)

    # The palette itself is module-level (_palette); only the theme poll needs
    # to be here, because it caches.
    _dm_cache: list = [False, 0.0]

    def _is_dark() -> bool:
        # Polled rather than event-driven: Windows broadcasts WM_SETTINGCHANGE
        # for this, but Tk gives no clean hook for it without a message loop
        # subclass, and a registry read is cheap.  Two seconds is fast enough
        # that flipping the system theme looks immediate.
        now = time.monotonic()
        if now - _dm_cache[1] > 2.0:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                ) as key:
                    val = winreg.QueryValueEx(key, "AppsUseLightTheme")[0]
                _dm_cache[0] = (val == 0)
            except Exception:
                pass
            _dm_cache[1] = now
        return _dm_cache[0]

    # ── Hover cards ──────────────────────────────────────────────
    # Two cards, not one.  The old HUD borrowed a single sliding window for
    # both the network summary and the one-word button hints, so the two could
    # never be on screen together — and the minimised pill needs exactly that:
    # the hint saying what the button does while the status card says what the
    # network is doing.
    def _mk_card(fnt: font.Font, pad_x: int, pad_y: int):
        w = tk.Toplevel(root)
        w.overrideredirect(True)
        w.attributes("-topmost", True)
        w.attributes("-alpha", 0.96)
        w.configure(bg="#242424", highlightthickness=1,
                    highlightbackground="#4A4A4A")
        w.withdraw()
        lbl = tk.Label(w, text="", font=fnt, padx=pad_x, pady=pad_y, bd=0,
                       highlightthickness=0, bg="#242424", fg="#EDEDED",
                       justify="center")
        lbl.pack()
        w.update_idletasks()
        return w, lbl

    tag_win,  tag_label  = _mk_card(f_tag, 12, 5)   # rich network status
    hint_win, hint_label = _mk_card(f_ctl, 9, 3)    # one-word button hints

    _anim: dict = {}
    _tag_side = ["top"]

    def _slide(win: tk.Toplevel, axis: str, target: int, step: int,
               hide: bool) -> None:
        """Animate `win` along one axis until it reaches `target`."""
        key = str(win)
        if _anim.get(key):
            try:
                root.after_cancel(_anim[key])
            except Exception:
                pass
            _anim[key] = None

        def _place(v: int) -> None:
            if axis == "y":
                win.geometry(f"+{win.winfo_x()}+{v}")
            else:
                win.geometry(f"+{v}+{win.winfo_y()}")

        def _step() -> None:
            curr = win.winfo_y() if axis == "y" else win.winfo_x()
            if (step < 0 and curr <= target) or (step > 0 and curr >= target):
                _place(target)
                if hide:
                    win.withdraw()
                _anim[key] = None
                return
            _place(curr + step)
            _anim[key] = root.after(10, _step)

        _anim[key] = root.after(0, _step)

    def _pop_card(win: tk.Toplevel, lbl: tk.Label, widget: tk.Widget,
                  text: str, side: str = "top") -> None:
        """Slide a card out from under the HUD carrying `text`.

        side="top" centres it over `widget`, which is how a tile or a button
        explains itself.  side="left" slides it out of the HUD's left edge,
        which is where the minimised pill's status has to go — there is no
        room above a chip sitting in the corner of the screen, and the whole
        point of the pill is that it is out of the way.
        """
        if not text:
            return
        lbl.config(text=text)
        win.update_idletasks()
        tw, th = win.winfo_reqwidth(), win.winfo_reqheight()
        try:
            scr_w = root.winfo_screenwidth()
        except Exception:
            scr_w = 1920

        if side == "left":
            rest_x   = root.winfo_rootx() - 4
            target_x = max(2, rest_x - tw)
            y        = root.winfo_rooty() + (root.winfo_height() - th) // 2
            if win.state() == "withdrawn":
                win.geometry(f"{tw}x{th}+{rest_x}+{y}")
                win.deiconify()
            else:
                win.geometry(f"{tw}x{th}+{win.winfo_x()}+{y}")
            win.lift()
            root.lift()
            win.update_idletasks()
            _slide(win, "x", target_x, -14, False)
        else:
            bx = widget.winfo_rootx()
            bw = widget.winfo_width()
            tx = bx + (bw // 2) - (tw // 2)
            # A hint on the far-right buttons would otherwise hang off-screen.
            tx = max(2, min(tx, scr_w - tw - 2))
            target_y = root.winfo_rooty() - th
            if win.state() == "withdrawn":
                win.geometry(f"{tw}x{th}+{tx}+{root.winfo_rooty()}")
                win.deiconify()
            else:
                win.geometry(f"{tw}x{th}+{tx}+{win.winfo_y()}")
            win.lift()
            root.lift()
            win.update_idletasks()
            _slide(win, "y", target_y, -3, False)

    _hide_id: list = [None]

    def _hide_cards() -> None:
        try:
            if tag_win.state() != "withdrawn":
                if _tag_side[0] == "left":
                    _slide(tag_win, "x", root.winfo_rootx() - 4, 14, True)
                else:
                    _slide(tag_win, "y", root.winfo_rooty(), 3, True)
            if hint_win.state() != "withdrawn":
                _slide(hint_win, "y", root.winfo_rooty(), 3, True)
        except Exception as ex:
            log.debug("hide cards: %s", ex)

    def _cancel_hide() -> None:
        if _hide_id[0]:
            try:
                root.after_cancel(_hide_id[0])
            except Exception:
                pass
            _hide_id[0] = None

    def _on_leave(_e: tk.Event | None = None) -> None:
        _cancel_hide()
        _hide_id[0] = root.after(300, _hide_cards)

    # ── What a link is called ────────────────────────────────────
    # Two different names for the same link, deliberately.
    #
    # The TILE gets a fixed word for the piece of hardware — which port the
    # traffic would leave by.  That never changes, so the tile never changes
    # width for a reason the user did not cause, and three tiles side by side
    # read as three choices rather than three unrelated strings.  It also fixes
    # the cable, which used to inherit whatever Windows' Network Location
    # Awareness had decided to call the segment — usually the literal word
    # "Network", occasionally "Network 2", which tells the user nothing.
    #
    # The HOVER CARD gets the network name — the SSID for the two radios, the
    # NLA name for the cable.  That is the volatile, interesting half, and a
    # card that only appears on purpose is the right place for it.
    # Keyed by what is physically in the slot (_slot_kind), not by the slot:
    # slot 2 is normally a Wi-Fi dongle but can be a spare wired adapter, and
    # slot 3 can be a phone or an Ethernet cable.  No brand appears anywhere.
    _KIND_FALLBACK = {"wifi": "Wi-Fi", "tether": "Phone tether", "cable": "Wired network"}
    _KIND_SEARCH   = {"wifi": "Searching…", "tether": "Phone not sharing", "cable": "No cable"}

    def _tile_label(kind: str) -> str:
        """The hardware word painted on the tile: Wi-Fi, Wi-Fi 2, Tether, Cable."""
        return _slot_label(kind)

    def _squash(s: str) -> str:
        """Letters and digits only, folded — for comparing names for sameness.

        "Wi-Fi", "WIFI" and "wi fi" are the same word to a reader, so they have
        to be the same string to the check that decides whether printing both
        would be a repetition.
        """
        return "".join(c for c in s if c.isalnum()).casefold()

    def _link_name(kind: str, ssid: str, op: int) -> str:
        """The network this link is attached to, for the hover card."""
        if ssid:
            return ssid
        if op != 1:
            return _KIND_SEARCH[_slot_kind(kind)]
        return _KIND_FALLBACK[_slot_kind(kind)]

    def _net_card_text(kind: str, with_adapter: bool = False) -> str:
        """Name and verdict for one link, for the hover card.

        `with_adapter` prefixes the hardware word.  It is off for tile hovers,
        because the pointer is already sitting on a tile with that word painted
        on it, and on for the minimised pill, where there is no tile on screen
        to supply the context and the SSID alone would not say which radio it
        arrived on.
        """
        with state_lock:
            op     = state.get(f"{kind}_op", 0)
            ssid   = state.get(f"{kind}_ssid", "")
            band   = state.get(f"{kind}_band", "")
            gb     = state.get(f"{kind}_gb", 0.0)
            rtt    = state.get(f"{kind}_rtt", 0.0)
            jit    = state.get(f"{kind}_jit", 0.0)
            loss   = state.get(f"{kind}_loss", 0.0)
            hist_n = state.get(f"{kind}_hist_n", 0)
            q_left   = state.get(f"{kind}_requal_left", 0.0)
            q_failed = state.get(f"{kind}_ever_failed", False)
            q_stable = state.get(f"{kind}_stable", False)
        if not op:
            return ""
        # Two lines, and only what the tile cannot already say.
        #
        # Line one is the network NAME alone.  The hardware word and the
        # ownership circle both came off: the word is painted on the tile the
        # pointer is sitting on, and ownership is said by that tile's highlight
        # and sunken relief.  Repeating either here spends the card's most
        # readable line on something the user is already looking at, and pushes
        # the one thing the tile has no room for — the SSID — off to the right.
        #
        # Line two is the verdict and the session total.  The millisecond
        # figure and the live throughput are gone for the same reason: the tile
        # carries the throughput as a number that updates five times a second,
        # and a latency reading is a means to the verdict, not a substitute for
        # it.  The GB total stays because it appears nowhere else.
        head = _link_name(kind, ssid, op)
        # The band, when Windows reveals it (Location on): the one thing that
        # tells "Home" on 2.4 GHz from "Home" on 5 GHz.
        if ssid and band:
            head = f"{head}  ·  {band}"
        # The prefix is only worth adding when the name beside it is a real
        # network name.  With no SSID, _link_name has already fallen back to
        # something that names the hardware — "Wired", "USB tether" — and
        # pairing that with the hardware word produces "Cable — Wired", which
        # says one thing twice and reads like a bug.  The second guard is for
        # the network that happens to be *called* WIFI, which is rare but real
        # and would otherwise render as "WIFI — WIFI".
        if with_adapter and ssid and _squash(ssid) != _squash(_tile_label(kind)):
            head = f"{_tile_label(kind)}  —  {head}"
        parts = ["No data" if _is_ghost(kind)
                 else _call_verdict(rtt, jit, loss, bool(rtt), hist_n)[1]]
        if q_failed and not q_stable and q_left > 0:
            parts.append(f"verifying {int(q_left // 60)}:{int(q_left % 60):02d}")
        parts.append(f"{gb:.2f} GB")
        return head + "\n" + "  ·  ".join(parts)

    def _show_net_card(widget: tk.Widget, kind: str, side: str = "top",
                       with_adapter: bool = False) -> None:
        txt = _net_card_text(kind, with_adapter)
        if not txt:
            _hide_cards()
            return
        _tag_side[0] = side
        _pop_card(tag_win, tag_label, widget, txt, side)

    def _show_hint(widget: tk.Widget, text: str) -> None:
        _pop_card(hint_win, hint_label, widget, text, "top")

    def _hint(text: str):
        """Attach a one-word auto-hiding hint to a control button."""
        def _enter(e: tk.Event) -> None:
            _cancel_hide()
            _show_hint(e.widget, text)
        return _enter

    # ── Dragging ─────────────────────────────────────────────────
    # Offsets are taken from the pointer's screen position rather than from
    # the event widget, so every surface that is not a button — the grab
    # border, the gaps, the icons — can carry the same two handlers and
    # behave identically.
    def _start_move(e: tk.Event) -> None:
        root._ox = e.x_root - root.winfo_x()
        root._oy = e.y_root - root.winfo_y()
        _hide_cards()

    def _do_move(e: tk.Event) -> None:
        x = e.x_root - getattr(root, "_ox", 0)
        y = e.y_root - getattr(root, "_oy", 0)
        with state_lock:
            state["anchor_x"] = x + root.winfo_width()
            state["anchor_y"] = y + root.winfo_height()
        root.geometry(f"+{x}+{y}")

    def _bind_drag(w: tk.Misc) -> None:
        w.bind("<Button-1>",  _start_move)
        w.bind("<B1-Motion>", _do_move)

    _bind_drag(fr)
    _bind_drag(body)

    # ── Manual switching ─────────────────────────────────────────
    # Debounce is per-target, not global.  A single shared timestamp meant
    # that clicking Wi-Fi and then immediately clicking Cable — the exact
    # thing a user does when the first pick was wrong — threw the second
    # click away, which reads as the HUD ignoring you.
    _last_click: dict = {}
    _MANUAL_DEBOUNCE = 0.15

    # The tile the user just asked for, and how long to keep showing it as
    # theirs before falling back to what the routing table actually says.
    # Windows takes a beat to move the default route and the guard thread
    # only re-reads it every 250ms; without this the tile stays visibly
    # unselected for up to half a second after a click, which is precisely
    # long enough to make someone click again.
    _pending: list = [None, 0.0]
    PENDING_GRACE = 6.0

    def _manual(target: str) -> None:
        # A click is an instruction, not a suggestion.  AUTO goes off, the
        # manual lock goes on so route_guard stops second-guessing it, and the
        # route is forced immediately rather than waiting out the hold-down.
        now = time.time()
        if now - _last_click.get(target, 0.0) < _MANUAL_DEBOUNCE:
            return
        _last_click[target] = now
        _pending[0] = target
        _pending[1] = time.monotonic() + PENDING_GRACE
        with state_lock:
            state["auto_mode"]      = False
            state["manual_lock"]    = True
            state["manual_since"]   = time.monotonic()
            state["last_switch_ts"] = time.monotonic()
        log.info("Manual override: hard switch to %s", target)
        _apply_route_async(target, force=True, reason="manual click")
        # Repaint now rather than waiting up to 200ms for the next tick, so
        # the tile lights up under the pointer on the same frame as the click.
        try:
            root.after_idle(_tick_paint_only)
        except Exception:
            pass

    # ── Tiles ────────────────────────────────────────────────────
    # Still a Frame rather than a Button: a Button sizes itself to its string,
    # and these have to be centred inside a width the HUD decides.
    #
    # The tile carries one thing now — text.  The drawn kind icon and the
    # ownership circle both went, because both were saying something the tile
    # was already saying twice over: the icon duplicated the word (WIFI next to
    # a Wi-Fi glyph), and the circle duplicated the highlight colour and the
    # sunken relief.  Removing them also removed ~31px of furniture per tile,
    # which the label now gets to spend on being readable.
    # Role keys only.  The adapter NAME behind each tile is looked up at the
    # moment it is needed (_role_name), never captured here: the hot-plug thread
    # renames roles while the HUD is running, and a tile holding the name it
    # was built with stayed hidden for the new adapter and, if clicked,
    # switched the route to an adapter that no longer existed.
    _KINDS = ROLE_PRIORITY         # left to right: Wi-Fi, Wi-Fi 2, Tether/Cable
    tiles: dict[str, dict] = {}
    TILE_H = UI_HEIGHT - 2 * GRIP_PX - 2

    _press = {"x": 0, "y": 0}

    def _tile_press(e: tk.Event) -> None:
        _press["x"], _press["y"] = e.x_root, e.y_root
        _start_move(e)

    def _tile_release(kind: str):
        def _fire(e: tk.Event) -> None:
            # A click that travelled was a drag, and dragging the HUD must
            # never switch the route out from under the user.
            if (abs(e.x_root - _press["x"]) > 4
                    or abs(e.y_root - _press["y"]) > 4):
                return
            _manual(_role_name(kind))
        return _fire

    for _kind in _KINDS:
        outer = tk.Frame(body, bd=1, relief=tk.RAISED, highlightthickness=1,
                         width=TILE_MIN_PX, height=TILE_H)
        outer.pack_propagate(False)
        row  = tk.Frame(outer, bd=0, highlightthickness=0)
        # The kind icon is back, by request: a drawn glyph (Wi-Fi arcs, a
        # phone for a tether, a plug for a cable) tinted with the link's health.
        ico  = tk.Canvas(row, width=TILE_ICON_PX, height=TILE_ICON_PX, bd=0,
                         highlightthickness=0)
        ico.pack(side="left", padx=(0, 6))
        txt  = tk.Label(row, text="", font=f_b, bd=0, highlightthickness=0,
                        padx=0, pady=0, anchor="center")
        txt.pack(side="left")
        # Placed dead centre, so the content sits in the middle of whatever
        # width the tile currently has instead of hugging its left edge.
        row.place(relx=0.5, rely=0.5, anchor="center")

        for _w in (outer, row, ico, txt):
            _w.bind("<ButtonPress-1>",   _tile_press)
            _w.bind("<B1-Motion>",       _do_move)
            _w.bind("<ButtonRelease-1>", _tile_release(_kind))
            _w.bind("<Enter>", lambda e, k=_kind, o=outer: (
                _cancel_hide(), _show_net_card(o, k)))
            _w.bind("<Leave>", _on_leave)

        tiles[_kind] = {
            "outer": outer, "row": row, "txt": txt, "ico": ico,
            "w": TILE_MIN_PX, "shrink_at": None, "shrink_to": TILE_MIN_PX,
            "badge": "", "clear_at": None,
            # Last values pushed into Tk, so a tick that changed nothing costs
            # no widget writes.  Each .config() on a mapped widget queues a
            # redraw whether or not the value differs, and this loop runs five
            # times a second forever.
            "paint_sig": None,
        }

    def _toggle_auto() -> None:
        with state_lock:
            state["auto_mode"] = not state["auto_mode"]
            if state["auto_mode"]:
                state["manual_lock"] = False   # AUTO back on releases the pin
                _pending[0] = None
                log.info("AUTO re-enabled – manual lock released")

    auto_btn = tk.Button(body, text="AUTO", font=f_b, bd=1, relief=tk.RAISED,
                         command=_toggle_auto)
    def _auto_enter(e: tk.Event) -> None:
        _cancel_hide()
        n, _pb = today_figures()
        extra = ("\nStepped in %d time%s today" % (n, "" if n == 1 else "s")) if n else ""
        _show_hint(e.widget, "Auto-pick the best link" + extra)

    auto_btn.bind("<Enter>", _auto_enter)
    auto_btn.bind("<Leave>", _on_leave)
    _auto_sig: list = [None]

    # ── USE PROFILE: the gear, and the panel behind it ────────────
    #
    # A second control beside AUTO, and deliberately a much quieter one.  AUTO
    # is a switch someone flips several times a day, so it spends the space to
    # say ON or OFF in words.  This is a preference set when the shape of the
    # day changes — joining a board call, going live, starting a match — and
    # then forgotten, so it is a single glyph.
    #
    # It still has to report its own state, because a control that silently
    # changes how the whole HUD behaves and looks identical either way is a
    # trap.  It does that with colour rather than text: the gear tints and
    # highlights whenever the tuning is anything other than General/Balanced,
    # so "I have left this somewhere unusual" is visible at a glance, and
    # hovering names the profile outright.
    _menu_open    = [False]
    _menu_left_at = [0.0]

    gear = tk.Frame(body, bd=1, relief=tk.RAISED, highlightthickness=0,
                    width=GEAR_W)
    gear.pack_propagate(False)
    gear_icon = tk.Canvas(gear, width=GEAR_PX, height=GEAR_PX, bd=0,
                          highlightthickness=0)
    # place() rather than pack(), so the glyph is centred on both axes of a
    # column whose height is decided by the HUD rather than by its contents.
    gear_icon.place(relx=0.5, rely=0.5, anchor="center")
    _gear_sig: list = [None]

    menu_win = tk.Toplevel(root)
    menu_win.overrideredirect(True)
    menu_win.attributes("-topmost", True)
    menu_win.attributes("-alpha", 0.98)
    menu_win.configure(bg="#242424", highlightthickness=1,
                       highlightbackground="#4A4A4A")
    menu_win.withdraw()

    m_pad = tk.Frame(menu_win, bd=0, highlightthickness=0)
    m_pad.pack(fill="both", expand=True, padx=10, pady=8)

    def _bind_tree(w: tk.Misc, seq: str, fn) -> None:
        """Bind on a container AND on everything inside it.

        Tk delivers a click to the deepest widget under the pointer and does
        not walk it back up to the parents, so a _row built from a frame and
        three labels would otherwise only be clickable in the few pixels of
        gap between its own text.
        """
        w.bind(seq, fn)
        for c in w.winfo_children():
            _bind_tree(c, seq, fn)

    m_head1 = tk.Label(m_pad, text="WHAT ARE YOU USING THIS FOR?", font=f_mhead,
                       anchor="w", bd=0, highlightthickness=0)
    m_head1.pack(fill="x", pady=(0, 6))

    # Each profile is a raised, bordered, hand-cursored button rather than a
    # line of text with a click binding.  The earlier version worked and looked
    # like a list: nothing about it said "these four things are pressable", so
    # the only affordance was the radio dot, which reads as a status marker at
    # least as readily as a control.  Relief and a hover state say it outright.
    _prof_rows: dict = {}
    for _pname in PROFILE_ORDER:
        _p  = PROFILES[_pname]
        _row = tk.Frame(m_pad, bd=1, relief=tk.RAISED, highlightthickness=0,
                        cursor="hand2", padx=9, pady=6)
        _row.pack(fill="x", pady=2)
        # Fixed-width marker column: both states occupy the same space, so the
        # four labels start on the same pixel whichever one is selected.  A
        # marker that appears and disappears would shift every row it touches.
        _mark = tk.Label(_row, text="", font=f_mname, width=2, anchor="nw",
                         bd=0, highlightthickness=0)
        _mark.pack(side="left", anchor="n")
        _col = tk.Frame(_row, bd=0, highlightthickness=0)
        _col.pack(side="left", fill="x", expand=True)
        _name = tk.Label(_col, text=_p["label"], font=f_mname, anchor="w",
                         justify="left", bd=0, highlightthickness=0)
        _name.pack(fill="x")
        _desc = tk.Label(_col, text=_p["blurb"], font=f_msub, anchor="w",
                         justify="left", bd=0, highlightthickness=0)
        _desc.pack(fill="x")
        # The bandwidth line — the benchmark the profile is actually built
        # around, now that there is no second dial to move it.
        _need = tk.Label(_col, text=_p["needs"], font=f_msub, anchor="w",
                         justify="left", bd=0, highlightthickness=0)
        _need.pack(fill="x")
        _prof_rows[_pname] = {"row": _row, "col": _col, "mark": _mark,
                              "name": _name, "desc": _desc, "need": _need}

    # ── Primary connection ───────────────────────────────────────
    # Three buttons, one per slot, labelled with what is actually in the slot.
    # The chosen one is the link AUTO prefers and returns to.
    m_head2 = tk.Label(m_pad, text="PRIMARY CONNECTION  ·  AUTO PREFERS IT",
                       font=f_mhead, anchor="w", bd=0, highlightthickness=0)
    m_head2.pack(fill="x", pady=(10, 6))
    m_prim = tk.Frame(m_pad, bd=0, highlightthickness=0)
    m_prim.pack(fill="x")
    _prim_btns: dict = {}
    for _pk in ROLE_PRIORITY:
        _pb = tk.Label(m_prim, text="", font=f_mname, bd=1, relief=tk.RAISED,
                       cursor="hand2", padx=10, pady=5)
        _pb.pack(side="left", padx=(0, 6))
        _prim_btns[_pk] = _pb

    # The live numbers the chosen profile produces, in the same left margin as
    # everything above it.  Kept because this menu changes routing behaviour
    # and the user is owed a plain statement of what they just asked for.
    m_foot = tk.Label(m_pad, text="", font=f_msub, anchor="w", justify="left",
                      bd=0, highlightthickness=0)
    m_foot.pack(fill="x", pady=(9, 0))

    # ── Options, and what SpareNet did today ─────────────────────
    # Three switches in the same pressable-row style as the profiles, so they
    # read as controls rather than as status.  Each one says in plain words
    # what it does, because each one changes something real.
    m_head3 = tk.Label(m_pad, text="OPTIONS", font=f_mhead, anchor="w",
                       bd=0, highlightthickness=0)
    m_head3.pack(fill="x", pady=(12, 6))
    _OPTS = (
        ("autostart", "Start with Windows",
         "Starts when you sign in, with no admin prompt"),
        ("saver", "Save phone data",
         "Checks a tethered phone less often while you use it"),
        ("update", "Check for updates once a day",
         "One request to GitHub. Nothing is installed"),
    )
    _opt_rows: dict = {}
    for _okey, _otitle, _osub in _OPTS:
        _orow = tk.Frame(m_pad, bd=1, relief=tk.RAISED, highlightthickness=0,
                         cursor="hand2", padx=9, pady=5)
        _orow.pack(fill="x", pady=2)
        _obox = tk.Label(_orow, text="", font=f_mname, width=2, anchor="nw",
                         bd=0, highlightthickness=0)
        _obox.pack(side="left", anchor="n")
        _ocol = tk.Frame(_orow, bd=0, highlightthickness=0)
        _ocol.pack(side="left", fill="x", expand=True)
        _oname = tk.Label(_ocol, text=_otitle, font=f_mname, anchor="w",
                          justify="left", bd=0, highlightthickness=0)
        _oname.pack(fill="x")
        _osubl = tk.Label(_ocol, text=_osub, font=f_msub, anchor="w",
                          justify="left", bd=0, highlightthickness=0)
        _osubl.pack(fill="x")
        _opt_rows[_okey] = {"row": _orow, "col": _ocol, "box": _obox,
                            "name": _oname, "sub": _osubl, "text": _osub}

    m_today = tk.Label(m_pad, text="", font=f_msub, anchor="w", justify="left",
                       bd=0, highlightthickness=0)
    m_today.pack(fill="x", pady=(9, 0))

    def _opt_value(okey: str):
        if okey == "autostart":
            return _autostart_state[0]
        if okey == "saver":
            return _saver_on[0]
        return _load_cfg().get("update_check") is True

    def _paint_opt(okey: str) -> None:
        pal = current_pal
        r = _opt_rows[okey]
        val = _opt_value(okey)
        busy = okey == "autostart" and (_autostart_busy[0] or val is None)
        bg = pal["btn"]
        r["row"].config(bg=bg)
        r["col"].config(bg=bg)
        r["box"].config(bg=bg, text="☑" if val else "☐",
                        fg=pal["ready"] if val else pal["dim"])
        r["name"].config(bg=bg, fg=pal["card_fg"])
        r["sub"].config(bg=bg, fg=pal["dim"],
                        text=("Checking…" if busy else r["text"]))

    def _today_text() -> str:
        n, phone_b = today_figures()
        lines = [("Today: SpareNet stepped in %d time%s" % (n, "" if n == 1 else "s"))
                 if n else "Today: no failovers needed so far"]
        if phone_b >= 100_000:
            lines.append("Its own checks on your phone: about %.1f MB"
                         % (phone_b / 1_000_000))
        if _update_info.get("latest"):
            lines.append("Version %s is available – click to open"
                         % _update_info["latest"])
        return "\n".join(lines)

    def _open_update(_e: tk.Event | None = None) -> None:
        url = _update_info.get("url")
        if url:
            try:
                os.startfile(url)
            except Exception as ex:
                log.debug("open update page: %s", ex)

    m_today.bind("<Button-1>", _open_update)

    def _after_autostart() -> None:
        if _autostart_busy[0]:
            root.after(400, _after_autostart)
            return
        if _menu_open[0]:
            _sync_menu()
            _place_menu()

    def _pick_opt(okey: str):
        def _fire(_e: tk.Event | None = None) -> None:
            if okey == "autostart":
                # Not while the current state is still being read: a click on
                # "Checking…" would otherwise create a task that may exist.
                if _autostart_busy[0] or _autostart_state[0] is None:
                    return
                want = not bool(_autostart_state[0])
                _autostart_busy[0] = True
                threading.Thread(target=autostart_set, args=(want,),
                                 name="autostart_set", daemon=True).start()
                root.after(400, _after_autostart)
            elif okey == "saver":
                _saver_on[0] = not _saver_on[0]
                val = _saver_on[0]
                _cfg_update(lambda c: c.__setitem__("phone_data_saver", val))
                log.info("Phone data saver turned %s", "on" if val else "off")
            else:
                val = not (_load_cfg().get("update_check") is True)

                def _set(c, v=val):
                    c["update_check"] = v
                    if v:
                        c["update_checked_at"] = 0
                _cfg_update(_set)
                log.info("Daily update check turned %s", "on" if val else "off")
            _sync_menu()
            _place_menu()
        return _fire

    _hover_row: list = [None]

    def _paint_row(pname: str) -> None:
        """One row, in whichever of its three states it is currently in."""
        pal = current_pal
        r   = _prof_rows[pname]
        on  = (pname == _profile_name)
        if on:
            bg, rel = pal["act"], tk.SUNKEN
        elif _hover_row[0] == pname:
            bg, rel = pal["idl"], tk.RAISED
        else:
            bg, rel = pal["btn"], tk.RAISED
        r["row"].config(bg=bg, relief=rel)
        r["col"].config(bg=bg)
        r["mark"].config(bg=bg, text="●" if on else "○",
                         fg=pal["ready"] if on else pal["dim"])
        r["name"].config(bg=bg, fg=pal["card_fg"])
        r["desc"].config(bg=bg, fg=pal["dim"])
        r["need"].config(bg=bg, fg=pal["spd"] if on else pal["dim"])

    def _sync_menu() -> None:
        """Repaint the panel from the live selection and the live palette."""
        pal = current_pal
        try:
            menu_win.configure(bg=pal["card"],
                               highlightbackground=pal["card_line"])
            m_pad.config(bg=pal["card"])
            m_head1.config(bg=pal["card"], fg=pal["dim"])
            for pname in _prof_rows:
                _paint_row(pname)
            m_head2.config(bg=pal["card"], fg=pal["dim"])
            m_prim.config(bg=pal["card"])
            prim_now = _auto_order()[0]
            for pk, pb in _prim_btns.items():
                on = (pk == prim_now)
                pb.config(text=("● " if on else "○ ") + _slot_label(pk),
                          bg=pal["act"] if on else pal["btn"],
                          fg=pal["card_fg"] if pk in _RUNTIME_ROLES else pal["dim"],
                          relief=tk.SUNKEN if on else tk.RAISED)
            t = _TUNE
            m_foot.config(
                bg=pal["card"], fg=pal["dim"],
                text=("Flags a link past %.0f ms · %.0f ms jitter · %.0f%% loss\n"
                      "Holds it %.0f s before AUTO is allowed to move"
                      % (t["call_latency_ms"], t["call_jitter_ms"],
                         t["call_loss_pct"], t["auto_switch_dwell"])))
            m_head3.config(bg=pal["card"], fg=pal["dim"])
            for okey in _opt_rows:
                _paint_opt(okey)
            m_today.config(bg=pal["card"], fg=pal["dim"], text=_today_text(),
                           cursor="hand2" if _update_info.get("latest") else "")
        except Exception as ex:
            log.debug("sync menu: %s", ex)

    def _place_menu() -> None:
        """Above the HUD if it fits, below if it does not, on screen either way."""
        try:
            menu_win.update_idletasks()
            mw = menu_win.winfo_reqwidth()
            mh = menu_win.winfo_reqheight()
            wl, wt, wr, _wb = get_hud_anchor(_root_hwnd(root))
            x = gear.winfo_rootx() - 6
            x = min(max(x, wl + 2), max(wl + 2, wr - mw - 2))
            y = root.winfo_rooty() - mh - 4
            if y < wt + 2:
                y = root.winfo_rooty() + root.winfo_height() + 4
            menu_win.geometry(f"{mw}x{mh}+{int(x)}+{int(y)}")
        except Exception as ex:
            log.debug("place menu: %s", ex)

    def _close_menu(_e: tk.Event | None = None) -> None:
        if not _menu_open[0]:
            return
        _menu_open[0] = False
        _gear_sig[0]  = None
        try:
            menu_win.withdraw()
        except Exception:
            pass

    def _pointer_in(w: tk.Misc) -> bool:
        try:
            px, py = root.winfo_pointerxy()
            x, y   = w.winfo_rootx(), w.winfo_rooty()
            return (x <= px < x + w.winfo_width()
                    and y <= py < y + w.winfo_height())
        except Exception:
            return False

    def _menu_autoclose() -> None:
        """Dismiss once the pointer has been away from both the panel and the
        HUD for a moment.

        An overrideredirect window never takes focus, so <FocusOut> never
        arrives and the usual click-outside-to-dismiss has nothing to hang
        off.  Polling the pointer is what is left — and it is the better
        behaviour anyway: the panel stays put for as long as it is being read
        and removes itself when attention moves on, without ever needing to be
        closed on purpose.  MENU_LINGER_SECS is the tolerance for a hand that
        crosses the gap between the gear and the panel.
        """
        if not _menu_open[0]:
            return
        if _pointer_in(menu_win) or _pointer_in(root):
            _menu_left_at[0] = 0.0
        else:
            now = time.monotonic()
            if _menu_left_at[0] == 0.0:
                _menu_left_at[0] = now
            elif now - _menu_left_at[0] >= MENU_LINGER_SECS:
                _close_menu()
                return
        root.after(150, _menu_autoclose)

    def _open_menu() -> None:
        _hide_cards()
        _sync_menu()
        _place_menu()
        try:
            menu_win.deiconify()
            menu_win.lift()
            pin_topmost(menu_win)
        except Exception as ex:
            log.debug("open menu: %s", ex)
            return
        _menu_open[0]    = True
        _menu_left_at[0] = 0.0
        _gear_sig[0]     = None
        root.after(150, _menu_autoclose)

    def _pick_profile(_name: str):
        def _fire(_e: tk.Event | None = None) -> None:
            if _name != _profile_name:
                set_profile(profile=_name)
                _gear_sig[0] = None
            _sync_menu()
            _place_menu()      # the footer's numbers changed, so may the height
        return _fire

    def _row_enter(pname: str):
        def _fire(_e: tk.Event | None = None) -> None:
            if _hover_row[0] != pname:
                _hover_row[0] = pname
                _paint_row(pname)
        return _fire

    def _row_leave(pname: str):
        def _fire(_e: tk.Event | None = None) -> None:
            if _hover_row[0] == pname:
                _hover_row[0] = None
                _paint_row(pname)
        return _fire

    for _pname, _r in _prof_rows.items():
        _bind_tree(_r["row"], "<Button-1>", _pick_profile(_pname))
        _bind_tree(_r["row"], "<Enter>",    _row_enter(_pname))
        _bind_tree(_r["row"], "<Leave>",    _row_leave(_pname))

    def _pick_primary(pk: str):
        def _fire(_e: tk.Event | None = None) -> None:
            set_primary(pk)
            _sync_menu()
        return _fire

    for _pk, _pb in _prim_btns.items():
        _pb.bind("<Button-1>", _pick_primary(_pk))

    for _okey, _r in _opt_rows.items():
        _bind_tree(_r["row"], "<Button-1>", _pick_opt(_okey))

    def _gear_release(e: tk.Event) -> None:
        # Same drag test the tiles use: the gear sits on the HUD's only
        # draggable strip, and a click that travelled was someone moving the
        # window, not asking for the menu.
        if abs(e.x_root - _press["x"]) > 4 or abs(e.y_root - _press["y"]) > 4:
            return
        _close_menu() if _menu_open[0] else _open_menu()

    def _gear_enter(_e: tk.Event) -> None:
        # The hint is where the glyph's missing label lives, and it has to do
        # two jobs at once: say what pressing this does — which a drawn gear
        # alone never quite does, since a gear could mean any settings at all —
        # and say which profile is running now.  Two lines, in that order,
        # because the first is what someone who has never pressed it needs and
        # the second is what someone who has been running it for an hour needs.
        _cancel_hide()
        _show_hint(gear, "Settings: use profile, primary line, options\n"
                         f"Now: {PROFILES[_profile_name]['label']}")

    for _gw in (gear, gear_icon):
        _gw.bind("<ButtonPress-1>",   _tile_press)
        _gw.bind("<B1-Motion>",       _do_move)
        _gw.bind("<ButtonRelease-1>", _gear_release)
        _gw.bind("<Enter>", _gear_enter)
        _gw.bind("<Leave>", _on_leave)

    # Shown in place of the tiles for the two states that are about the HUD
    # rather than about a link: shutting down, and having no adapters at all.
    notice = tk.Label(body, text="", font=f_ssid, bd=0, highlightthickness=0)
    _bind_drag(notice)

    # Which palette key the notice's text should follow, so a Windows theme
    # flip repaints it correctly instead of leaving a dark-theme red on a
    # light-theme background.  None when the notice is not on screen.
    _notice_role: list = [None]
    _shutting_down: list = [False]

    # ── Control column: minimise stacked over close ──────────────
    _minimized = [False]

    def _toggle_min() -> None:
        _minimized[0] = not _minimized[0]
        _hide_cards()
        _close_menu()
        log.info("HUD %s", "minimised to pill" if _minimized[0] else "expanded")

    ctl = tk.Frame(body, bd=0, highlightthickness=0, width=CTL_W)
    ctl.pack_propagate(False)

    min_btn = tk.Button(ctl, text="—", font=f_ctl, bd=1, relief=tk.RAISED,
                        command=_toggle_min)

    def _off_and_kill() -> None:
        # "WAIT" no longer fits on a button this narrow, so the notice takes
        # over the whole HUD, which is wide and already the thing the eye
        # lands on.
        off_btn.config(bg="orange")
        _shutting_down[0] = True
        _minimized[0] = False
        _close_menu()
        for w in (auto_btn, gear, ctl, pill, notice,
                  *(t["outer"] for t in tiles.values())):
            try:
                w.pack_forget()
            except Exception:
                pass
        _notice_role[0] = "warn"
        notice.config(text="   Switching off…   ",
                      bg=current_pal.get("bg", "#1C1C1C"),
                      fg=current_pal.get("warn", "orange"))
        notice.pack(side="left", fill="both", expand=True)
        _layout_sig[0] = None
        root.update()
        stop_event.set()
        _run_graceful_cleanup()
        log.info("SpareNet X button pressed — exiting.")
        os._exit(0)

    root.bind("<Alt-F4>", lambda e: _off_and_kill())

    off_btn = tk.Button(ctl, text="✕", font=f_ctl, fg="white",
                        bd=1, relief=tk.RAISED, command=_off_and_kill)

    # An exact half each, with no dead strip between them.  The previous split
    # left the pair at 48% apiece with a 4% gap, which made the minimise button
    # measurably the smaller of the two and awkward to hit; they are now the
    # same size, the same font and the same weight, and the column is wider.
    min_btn.place(relx=0, rely=0.0, relwidth=1.0, relheight=0.5)
    off_btn.place(relx=0, rely=0.5, relwidth=1.0, relheight=0.5)

    min_btn.bind("<Enter>", _hint("Minimize"))
    min_btn.bind("<Leave>", _on_leave)
    off_btn.bind("<Enter>", _hint("Switch-off"))
    off_btn.bind("<Leave>", _on_leave)
    _bind_drag(ctl)

    # ── Minimised form ───────────────────────────────────────────
    # Not a real minimise — the whole point of this HUD is that it stays in
    # front of everything.  It collapses to a chip that still reports whether
    # the live link is healthy, and one click brings the full HUD back.
    pill = tk.Frame(body, bd=1, relief=tk.RAISED, highlightthickness=0)
    pill_icon = tk.Canvas(pill, width=ICON_PX, height=ICON_PX, bd=0,
                          highlightthickness=0)
    pill_icon.pack(padx=6, pady=1)

    # Redrawing the glyph means deleting and re-creating three canvas items.
    # The colour only moves when the link's health does, which is rare, so the
    # last-drawn signature is kept and the redraw skipped when it matches.
    _pill_sig: list = [None]

    def _pill_enter(_e: tk.Event) -> None:
        # Both cards at once: the hint says what the button does, the status
        # card — pushed out to the left, where there is room beside a chip in
        # the screen corner — says what the network is doing.
        _cancel_hide()
        _show_hint(pill, "Expand")
        with state_lock:
            owner = state.get("route_owner_idx", 0)
            live  = [(k, state.get(f"{k}_idx", 0), state.get(f"{k}_op", 0))
                     for k in ("wifi", "eth", "usb")]
        kind = next((k for k, i, o in live if o == 1 and owner and i == owner), None)
        if kind is None:
            kind = next((k for k, _i, o in live if o == 1), None)
        if kind:
            _show_net_card(pill, kind, side="left", with_adapter=True)

    def _pill_release(e: tk.Event) -> None:
        if abs(e.x_root - _press["x"]) > 4 or abs(e.y_root - _press["y"]) > 4:
            return
        _toggle_min()

    for _w in (pill, pill_icon):
        _w.bind("<ButtonPress-1>",   _tile_press)
        _w.bind("<B1-Motion>",       _do_move)
        _w.bind("<ButtonRelease-1>", _pill_release)
        _w.bind("<Enter>", _pill_enter)
        _w.bind("<Leave>", _on_leave)

    _last_visible: list = []
    _layout_sig:   list = [None]

    def _relayout(now_visible: list, minimized: bool,
                  online_elsewhere: bool = False) -> None:
        """Repack only when the shape of the HUD actually changed.

        Repacking on every tick would make the window flicker and would fight
        the drag handler for position, so the visible-adapter set and the
        minimised flag are hashed and compared first.
        """
        # Once the user has pressed ✕ the HUD belongs to the shutdown notice
        # until the process goes.  Cleanup can take ten seconds or more, and
        # every adapter disappears while it runs — which is exactly the
        # condition that would otherwise repaint "No connection" over the
        # "Switching off…" the user is waiting on.
        if _shutting_down[0]:
            return
        sig = (tuple(now_visible), minimized, online_elsewhere and not now_visible)
        if _layout_sig[0] == sig:
            return
        for w in (auto_btn, gear, ctl, pill, notice,
                  *(t["outer"] for t in tiles.values())):
            try:
                w.pack_forget()
            except Exception:
                pass
        _notice_role[0] = None
        if minimized:
            pill.pack(side="left", fill="both", expand=True)
        elif not now_visible:
            # Nothing to choose between, so offering the choice is noise: the
            # three tiles and the AUTO toggle all describe links that are not
            # there.  One sentence replaces them, in the same place and the
            # same weight as the shutdown notice, because it is the same kind
            # of statement — the HUD reporting on itself rather than on a link.
            #
            # The control column stays.  Unlike "Switching off…", this state
            # has no end of its own; a user who wants the HUD out of the way
            # while they go and find a cable must still be able to reach ✕.
            _close_menu()
            # "No connection" only when it is true.  With more adapters than
            # slots, the one carrying traffic can be outside the three the HUD
            # manages; the machine is online and saying otherwise is exactly
            # the kind of message that sends someone off to fix a problem
            # they do not have.
            if online_elsewhere:
                _notice_role[0] = "dim"
                text = "   Online via another adapter   "
            else:
                _notice_role[0] = "err"
                text = "   No connection   "
            notice.config(text=text,
                          fg=current_pal.get(_notice_role[0], "#FF6B6B"),
                          bg=current_pal.get("bg", "#1C1C1C"))
            notice.pack(side="left", fill="both", expand=True)
            ctl.pack(side="right", fill="y", padx=(4, 0))
        else:
            # Far left, full height, mirroring the minimise/close column on
            # the far right.  The two ends of the HUD are now its two settings
            # areas and everything between them is live information — which
            # also keeps the profile button away from AUTO and the tiles, the
            # controls that change routing the instant they are clicked.
            gear.pack(side="left", fill="y", padx=(0, 4))
            auto_btn.pack(side="left", padx=(0, 3), pady=1)
            for kind in _KINDS:
                if kind in now_visible:
                    tiles[kind]["outer"].pack(side="left", padx=2, pady=0)
            ctl.pack(side="right", fill="y", padx=(4, 0))
        _layout_sig[0] = sig

    # The palette only moves when Windows' light/dark setting does, which is a
    # handful of times a year, but _paint_chrome was being called five times a
    # second and pushing eleven identical .config() calls into Tk every time.
    # Tk does not diff those — each one queues a redraw of the widget — so this
    # was ~55 pointless redraw requests a second for the lifetime of the
    # process.  One comparison against the last palette applied removes all of
    # them without changing a pixel of what is drawn.
    _chrome_sig: list = [None]

    def _paint_chrome(pal: dict) -> None:
        sig = (pal["grip"], pal["bg"], pal["btn"], pal["btn_fg"],
               pal["close"], pal["card"], pal["card_fg"], pal["card_line"])
        if _chrome_sig[0] == sig:
            return
        _chrome_sig[0] = sig
        root.config(bg=pal["grip"])
        fr.config(bg=pal["grip"])
        body.config(bg=pal["bg"])
        ctl.config(bg=pal["bg"])
        notice.config(bg=pal["bg"])
        if _notice_role[0]:
            notice.config(fg=pal[_notice_role[0]])
        min_btn.config(bg=pal["btn"], fg=pal["btn_fg"],
                       activebackground=pal["btn"], activeforeground=pal["btn_fg"])
        off_btn.config(bg=pal["close"], activebackground=pal["close"],
                       activeforeground="white")
        for w_, l_ in ((tag_win, tag_label), (hint_win, hint_label)):
            w_.configure(bg=pal["card"], highlightbackground=pal["card_line"])
            l_.config(bg=pal["card"], fg=pal["card_fg"])
        # The panel paints itself on open, so it only needs repainting here in
        # the one case it cannot catch: the system theme flipping while it is
        # already on screen.
        if _menu_open[0]:
            _sync_menu()

    # ── Health badges, with hysteresis ───────────────────────────
    # A badge has to earn its way on to a tile and then earn its way back off
    # again.  Mobile latency swings between 70ms and 190ms second to second;
    # reacting the instant it crosses a threshold produces a tile that flashes
    # "Slow" and clears it several times a minute.  That is not information,
    # it is noise that trains the user to ignore the one time it matters.
    def _stable_badge(kind: str, raw: str, since, now_m: float) -> str:
        t = tiles[kind]
        eligible = bool(raw) and since is not None and (now_m - since) >= _TUNE["badge_sustain_secs"]
        if eligible:
            t["badge"] = raw
            t["clear_at"] = None
        elif t["badge"]:
            if not raw or since is None:
                if t["clear_at"] is None:
                    t["clear_at"] = now_m
                elif now_m - t["clear_at"] >= _TUNE["badge_clear_secs"]:
                    t["badge"] = ""
                    t["clear_at"] = None
            else:
                # Still bad, just a different flavour of bad — keep it shown.
                t["clear_at"] = None
                t["badge"] = raw
        return t["badge"]

    _snapshot: dict = {}

    def _tick_paint_only() -> None:
        """Repaint from the last snapshot without re-reading state.

        Used to make a click land visually on the same frame it happened.
        """
        if _snapshot and not _minimized[0]:
            try:
                _paint_tiles(**_snapshot)
            except Exception as ex:
                log.debug("paint-only: %s", ex)

    def _paint_tiles(adapters, route_idx, tgt, pal, degraded,
                     state_rtt, state_jit, state_loss, state_hist,
                     requal, ssids) -> None:
        now_m = time.monotonic()
        if _pending[0] and now_m >= _pending[1]:
            _pending[0] = None

        for sys_name, kind, op, _stable, dl, ul, idx in adapters:
            if op != 1:
                continue
            t = tiles[kind]

            owns    = bool(route_idx) and idx == route_idx
            if owns and _pending[0] == sys_name:
                _pending[0] = None            # the click has landed
            claimed = (_pending[0] == sys_name) or (not route_idx and sys_name == tgt)
            active  = owns or claimed

            rtt    = state_rtt.get(kind, 0.0)
            jit    = state_jit.get(kind, 0.0)
            loss   = state_loss.get(kind, 0.0)
            hist_n = state_hist.get(kind, 0)

            raw_badge = _call_verdict(rtt, jit, loss, bool(rtt), hist_n)[0]
            badge = _stable_badge(kind, raw_badge, degraded.get(kind), now_m)
            if _is_offline(loss, hist_n):
                badge = "Offline"             # no waiting on a real outage
                t["badge"], t["clear_at"] = "", None

            left, _pct, failed, is_stable = requal.get(kind, (0.0, 0.0, False, False))
            verifying = bool(failed) and not is_stable and left > 0

            # Connected but proven to carry no data (bundle used up, or a
            # sign-in page): said at once, without waiting for the loss figure
            # to climb to the "offline" line.
            ghost = _is_ghost(kind)
            level = HEALTH_DOWN if ghost else _health_level(
                loss, hist_n, "" if badge == "Offline" else badge,
                waiting=verifying and not _speed_text(dl, ul))
            color = _health_color(level, active, pal)

            status = _tile_status(dl, ul, level, "" if badge == "Offline" else badge,
                                  verifying, active)
            if verifying and level != HEALTH_DOWN and not badge:
                status = f"{status}  ⏳{int(left // 60)}:{int(left % 60):02d}"
            # Two things worth saying in words rather than colour alone.
            # A ghost link — connected, but its data has run out — is a
            # different fault from "no internet" and has a different fix (top
            # up the bundle), so it gets its own name.  And for a few seconds
            # after AUTO moves the route, the tile that took over says where
            # the traffic came from, so a failover is seen and not guessed at.
            if ghost:
                status = "No data"
            note = state.get("switch_note")
            if (note and owns and level != HEALTH_DOWN
                    and now_m - note[0] < 10.0 and note[1] != sys_name):
                from_key = _key_for_name(note[1])
                status = f"↺ from {_tile_label(from_key) if from_key else 'other'}"

            name = _tile_label(kind)

            # The name is a fixed short word now and the furniture is gone, so
            # there is nothing left to ration: the label is simply the name,
            # a gap, and the status, and the tile is made whatever width that
            # comes to.  The gap is whitespace rather than a separator glyph —
            # with only two fields left to separate, a middle dot was punctuation
            # doing a job that spacing already does.
            fixed = TILE_PAD_PX + TILE_ICON_PX + 6
            label = f"{name} | {status}" if status else name

            # The elide is now a guard rail, not a layout step: it can only fire
            # on a label wide enough to shove the HUD off-screen, which the
            # fixed names make unreachable in practice.
            want = fixed + f_b.measure(label)
            if want > TILE_MAX_PX:
                label = _elide(label, f_b, TILE_MAX_PX - fixed)
                want  = TILE_MAX_PX
            want = max(TILE_MIN_PX, want)
            # One fixed width per tile: the widest thing it can ever say.  A
            # tile that resized with every reading kept the whole strip
            # shuffling sideways.  Measured once per name, then held.
            if t.get("fix_for") != name:
                t["fix_for"] = name
                t["fix_w"] = fixed + max(f_b.measure(f"{name} | {s}") for s in (
                    "888.8 Mb ↓  ⚠", "Verifying  ⏳88:88", "888.8 Mb ↓  ⏳88:88",
                    "No internet", "↺ from Wi-Fi 2"))
            want = min(TILE_MAX_PX, max(want, t["fix_w"]))

            # Growing is instant: information appearing must never be clipped.
            # Retracting waits — a width has to be surplus to requirements for
            # TILE_SHRINK_HOLD seconds before it is given back, because a
            # countdown ticking over would otherwise shove the HUD sideways
            # twice a second, which is far more distracting than a little
            # unused space.
            if want > t["w"]:
                t["w"] = want
                t["shrink_at"] = None
                t["outer"].config(width=want)
            elif want < t["w"]:
                if t["shrink_at"] is None:
                    t["shrink_at"] = now_m
                    t["shrink_to"] = want
                elif want > t["shrink_to"]:
                    # The label grew back part of the way.  That is a fresh
                    # requirement, so the clock restarts against the new width.
                    t["shrink_at"] = now_m
                    t["shrink_to"] = want
                else:
                    # Narrower still than what we were already waiting to give
                    # back.  Lower the target WITHOUT restarting the clock —
                    # the old code kept the wider figure and then needed a whole
                    # second hold to reach the width it already knew it wanted,
                    # so a tile that shed two fields in a row took twice as long
                    # to settle as one that shed them at once.
                    t["shrink_to"] = want
                    if now_m - t["shrink_at"] >= TILE_SHRINK_HOLD:
                        t["w"] = t["shrink_to"]
                        t["shrink_at"] = None
                        t["outer"].config(width=t["w"])
            else:
                t["shrink_at"] = None

            # With the dot gone, ownership is carried entirely by the fill, the
            # border and the relief — which is what those three were already
            # saying, so nothing was lost when the glyph went.
            tile_bg = pal["act"] if active else pal["idl"]
            relief  = tk.SUNKEN if owns else tk.RAISED
            edge    = pal["edge_act"] if active else pal["edge"]

            # Nothing changed since the last tick is the common case by a wide
            # margin — the label only moves when a speed reading does — so the
            # whole widget-write block is skipped on most frames.
            # A tether is shown as a network cable too: it is the wired line.
            icon_kind = "wifi" if _slot_kind(kind) == "wifi" else "eth"
            sig = (label, color, tile_bg, relief, edge, icon_kind)
            if t["paint_sig"] != sig:
                t["outer"].config(bg=tile_bg, relief=relief,
                                  highlightbackground=edge)
                t["row"].config(bg=tile_bg)
                _draw_icon(t["ico"], icon_kind, color, tile_bg, TILE_ICON_PX)
                t["txt"].config(text=label, fg=color, bg=tile_bg)
                t["paint_sig"] = sig

    _tick_errors = [0]

    def _tick() -> None:
        """One refresh, and always the next one.

        Rescheduling used to be the last line of the refresh itself, so a single
        exception anywhere in it — a Tk error on a widget mid-teardown, a value
        of an unexpected type — ended the loop for good.  The HUD then sat on
        screen showing the last thing it painted, "Connected" included, for as
        long as the program ran: the worst kind of wrong, because it looks right.
        """
        try:
            _tick_body()
        except Exception as ex:
            _tick_errors[0] += 1
            n = _tick_errors[0]
            if n <= 3 or n % 300 == 0:
                log.error("HUD refresh failed (#%d): %s", n, ex, exc_info=True)
        finally:
            try:
                root.after(200, _tick)
            except Exception:
                pass

    def _tick_body() -> None:
        nonlocal _last_visible
        pal = _palette(_is_dark())
        current_pal.update(pal)
        _paint_chrome(pal)

        with state_lock:
            adapters = [
                (WIFI_NAME, "wifi", state["wifi_op"], state["wifi_stable"],
                 state["wifi_dl"], state["wifi_ul"], state["wifi_idx"]),
                (ETH_NAME,  "eth",  state["eth_op"],  state["eth_stable"],
                 state["eth_dl"],  state["eth_ul"],  state["eth_idx"]),
                (USB_NAME,  "usb",  state["usb_op"],  state["usb_stable"],
                 state["usb_dl"],  state["usb_ul"],  state["usb_idx"]),
            ]
            ax, ay    = state["anchor_x"], state["anchor_y"]
            tgt       = state["active_target"]
            auto_on   = state["auto_mode"]
            route_idx = state["route_owner_idx"]
            degraded  = {k: state[f"{k}_degraded_since"]
                         for k in ("wifi", "eth", "usb")}
            state_rtt  = {k: state[f"{k}_rtt"]  for k in ("wifi", "eth", "usb")}
            state_jit  = {k: state[f"{k}_jit"]  for k in ("wifi", "eth", "usb")}
            state_loss = {k: state[f"{k}_loss"] for k in ("wifi", "eth", "usb")}
            state_hist = {k: state[f"{k}_hist_n"] for k in ("wifi", "eth", "usb")}
            ssids     = {k: state.get(f"{k}_ssid", "")
                         for k in ("wifi", "eth", "usb")}
            requal    = {k: (state[f"{k}_requal_left"], state[f"{k}_requal_pct"],
                             state[f"{k}_ever_failed"], state[f"{k}_stable"])
                         for k in ("wifi", "eth", "usb")}

        # Role keys, not names: the layout signature must not change just
        # because a role's adapter was renamed, and the tiles are keyed by role.
        now_visible = [item[1] for item in adapters if item[2] == 1]
        _last_visible = now_visible.copy()
        managed_idx = {item[6] for item in adapters if item[6]}
        online_elsewhere = bool(route_idx) and route_idx not in managed_idx
        _relayout(now_visible, _minimized[0], online_elsewhere)

        # ── Minimised: a chip, and nothing else to do ─────────────
        if _minimized[0]:
            live = [(k, i) for _n, k, o, _s, _d, _u, i in adapters if o == 1]
            owner_kind = next((k for k, i in live if route_idx and i == route_idx),
                              None)
            if owner_kind is None:
                dot_col = pal["dim"]
            else:
                loss   = state_loss.get(owner_kind, 0.0)
                hist_n = state_hist.get(owner_kind, 0)
                since  = degraded.get(owner_kind)
                if _is_offline(loss, hist_n):
                    dot_col = pal["err"]
                elif since is not None and (time.monotonic() - since) >= _TUNE["badge_sustain_secs"]:
                    dot_col = pal["warn"]
                else:
                    dot_col = pal["ready"]
            # Always the Wi-Fi glyph, whichever link happens to be carrying the
            # traffic.  The pill is a landmark before it is a readout — it has
            # to be findable in the corner of the screen at a glance, and a
            # marker that changes shape depending on the route is a marker you
            # have to identify before you can use it.  Which link is live is
            # still one hover away, and the colour still carries the health.
            sig = (dot_col, pal["idl"])
            if _pill_sig[0] != sig:
                _pill_sig[0] = sig
                pill.config(bg=pal["idl"])
                _draw_icon(pill_icon, "wifi", dot_col, pal["idl"])
            root.update_idletasks()
            _place_hud(ax, ay, root.winfo_reqwidth())
            return

        _snapshot.clear()
        _snapshot.update(dict(adapters=adapters, route_idx=route_idx, tgt=tgt,
                              pal=pal, degraded=degraded, state_rtt=state_rtt,
                              state_jit=state_jit, state_loss=state_loss,
                              state_hist=state_hist, requal=requal, ssids=ssids))
        _paint_tiles(**_snapshot)

        # Same reasoning as _paint_chrome: this button changes when the user
        # clicks it or when a link is lost, not five times a second.
        auto_sig = (auto_on, pal["ready"], pal["btn"], pal["dim"])
        if _auto_sig[0] != auto_sig:
            _auto_sig[0] = auto_sig
            if auto_on:
                auto_btn.config(text="↻ AUTO: ON", bg=pal["ready"], fg="white",
                                activebackground=pal["ready"], relief=tk.SUNKEN)
            else:
                auto_btn.config(text="■ AUTO: OFF", bg=pal["btn"], fg=pal["dim"],
                                activebackground=pal["btn"], relief=tk.RAISED)

        # Same change-only discipline as AUTO above.  The gear is tinted
        # whenever the tuning is anything other than General/Balanced, which is
        # the whole state readout a glyph-only button can carry — and it is the
        # readout that matters, because "this HUD is behaving unusually and I
        # forgot I asked for that" is the only way this feature can mislead.
        off_default = (_profile_name != "general")
        gear_sig = (off_default, _menu_open[0], pal["act"], pal["btn"],
                    pal["spd"], pal["btn_fg"])
        if _gear_sig[0] != gear_sig:
            _gear_sig[0] = gear_sig
            g_bg = pal["act"] if (off_default or _menu_open[0]) else pal["btn"]
            g_fg = pal["spd"] if off_default else pal["btn_fg"]
            gear.config(bg=g_bg,
                        relief=tk.SUNKEN if _menu_open[0] else tk.RAISED)
            _draw_gear(gear_icon, g_fg, g_bg, GEAR_PX)

        root.update_idletasks()
        _place_hud(ax, ay, root.winfo_reqwidth())
        # 5 redraws a second (scheduled by _tick) is past the point of visible
        # smoothness for text that changes this slowly, and each one wakes the CPU.

    def _place_hud(ax, ay, w: int) -> None:
        """Anchor the window by its bottom-right corner.

        Pinning that corner rather than the top-left is what keeps the HUD
        still while it widens and narrows — it grows leftwards, away from the
        tray, instead of marching across the screen.
        """
        h = UI_HEIGHT
        if ax is not None and ay is not None and not _point_on_a_monitor(
                int(ax) - w // 2, int(ay) - h // 2):
            # Dragged onto a monitor that has since gone — unplugged, or the
            # laptop undocked.  Left alone the HUD stays out there, invisible
            # and unreachable, ✕ included.  Back to the default corner.  The
            # test is the HUD's centre, so a HUD parked partly past a screen
            # edge on purpose is left where it was put.
            log.info("HUD was on a display that is no longer connected – "
                     "moving it back to the taskbar corner")
            with state_lock:
                state["anchor_x"] = state["anchor_y"] = None
            ax = ay = None
        if ax is None or ay is None:
            try:
                hwnd = root.winfo_id()
                hwnd = ctypes.windll.user32.GetAncestor(hwnd, 2)
            except Exception:
                hwnd = 0
            work_left, work_top, work_right, work_bottom = get_hud_anchor(hwnd)
            root.geometry(f"{w}x{h}+{work_right - w}+{work_bottom - h}")
        else:
            root.geometry(f"{w}x{h}+{int(ax) - w}+{int(ay) - h}")

    # ── Transparency ──────────────────────────────────────────────
    # The HUD is meant to be looked past, not at, so it sits well below opaque
    # and only firms up when the pointer arrives.  Tk fires <Leave> every time
    # the pointer crosses from one child widget to the next, which would make
    # a binding-driven version strobe; polling the pointer against the window
    # rectangle instead asks the only question that actually matters.
    _alpha = [HUD_ALPHA_IDLE]

    def _pointer_over() -> bool:
        try:
            px, py = root.winfo_pointerxy()
            x, y   = root.winfo_rootx(), root.winfo_rooty()
            return (x <= px < x + root.winfo_width()
                    and y <= py < y + root.winfo_height())
        except Exception:
            return False

    def _alpha_loop() -> None:
        settled = True
        try:
            # An open panel counts as attention even when the pointer is
            # sitting on the panel rather than the HUD, otherwise the HUD fades
            # out underneath the menu the user is reading.
            target = (HUD_ALPHA_HOVER if (_pointer_over() or _menu_open[0])
                      else HUD_ALPHA_IDLE)
            cur    = _alpha[0]
            if abs(cur - target) > 0.004:
                settled = False
                cur += ALPHA_FADE_STEP if target > cur else -ALPHA_FADE_STEP
                cur  = min(max(cur, HUD_ALPHA_IDLE), HUD_ALPHA_HOVER)
                _alpha[0] = cur
                root.attributes("-alpha", round(cur, 3))
        except Exception as ex:
            log.debug("alpha loop: %s", ex)
        root.after(15 if not settled else 110, _alpha_loop)

    # ── Stay on top of everything ─────────────────────────────────
    #
    # Separate from _tick on purpose.  _tick rebuilds label text and re-measures
    # the window, which is far too much work to run at the cadence needed to
    # beat a fullscreen app; this does one SetWindowPos and nothing else.
    _pin_state = {"fs": False}

    def _pin_loop() -> None:
        try:
            pin_topmost(root)
            for _c in (tag_win, hint_win, menu_win):
                if _c.state() != "withdrawn":
                    pin_topmost(_c)

            # A fullscreen app re-asserts its own z-order aggressively, so match
            # it: poll fast while one is in front, and drop back to a relaxed
            # cadence the moment it is gone so an idle desktop stays idle.
            fs = _foreground_is_fullscreen()
            if fs != _pin_state["fs"]:
                _pin_state["fs"] = fs
                log.debug("Topmost: fullscreen app %s – pin cadence %s",
                          "in front" if fs else "gone", "60ms" if fs else "250ms")
        except Exception as ex:
            log.debug("pin loop: %s", ex)
        root.after(60 if _pin_state["fs"] else 250, _pin_loop)

    # ── Start background threads ──────────────────────────────────
    global _THREAD_FACTORIES
    _THREAD_FACTORIES = {
        "radar":          radar_thread,
        "speed":          speed_thread,
        "auto_reconnect": auto_reconnect_thread,
        "route_guard":    route_guard_thread,
        "sentinel":       sentinel_thread,
        "hotplug":        hotplug_thread,
        "extras":         extras_thread,
    }
    for name, factory in _THREAD_FACTORIES.items():
        t = threading.Thread(target=factory, name=name, daemon=True)
        _thread_registry[name] = t
        t.start()

    threading.Thread(target=_watchdog, name="watchdog", daemon=True).start()

    # ── Power-up sequence ─────────────────────────────────────────
    # Registered (but not in _THREAD_FACTORIES, so never restarted) so that a
    # very early ✕ can wait for its PowerShell call before putting things back.
    _pu = threading.Thread(target=_power_up, name="power_up", daemon=True)
    _thread_registry["power_up"] = _pu
    _pu.start()

    # Extended styles have to be applied after Tk has actually created the
    # window, which overrideredirect + the first geometry pass guarantees.
    root.update_idletasks()
    keep_out_of_alt_tab(root)
    keep_out_of_alt_tab(tag_win)
    keep_out_of_alt_tab(hint_win)
    keep_out_of_alt_tab(menu_win)
    pin_topmost(root)

    _tick()
    _pin_loop()
    _alpha_loop()
    root.mainloop()

# ═══════════════════════════════════════════════════════════════
#  START WITH WINDOWS
#
#  A Windows scheduled task, run at sign-in with the user's highest rights.
#  That is what lets SpareNet start without a UAC prompt every time, while
#  still installing no service, driver or background process of its own: the
#  task is one entry in Task Scheduler, named "SpareNet", which the settings
#  switch creates and removes.  It points at THIS copy of the program, so
#  moving the folder means switching it off and on again.
# ═══════════════════════════════════════════════════════════════
_TASK_NAME = "SpareNet"
_autostart_state = [None]          # True / False once known, None = unknown
_autostart_busy  = [False]


def _launch_command() -> tuple[str, str, str]:
    """(program, arguments, working folder) that start this copy silently."""
    if _IS_FROZEN:
        return sys.executable, "", _app_dir()
    py = sys.executable
    pyw = os.path.join(os.path.dirname(py), "pythonw.exe")
    exe = pyw if os.path.exists(pyw) else py
    script = os.path.abspath(sys.argv[0])
    return exe, subprocess.list2cmdline([script]), _app_dir()


def autostart_query() -> bool:
    """Is a SpareNet task registered, pointing at this copy?"""
    rows = _ps_json(
        f"$t = Get-ScheduledTask -TaskName '{_psq(_TASK_NAME)}' -ErrorAction "
        "SilentlyContinue; if ($t) { $t.Actions | Select-Object Execute, "
        "Arguments | ConvertTo-Json -Compress }", timeout=15)
    exe, _args, _wd = _launch_command()
    ok = bool(rows) and any(
        os.path.normcase(str(r.get("Execute") or "").strip('"'))
        == os.path.normcase(exe) for r in rows)
    _autostart_state[0] = ok
    return ok


def autostart_set(on: bool) -> bool:
    """Create or remove the sign-in task.  Returns True on success."""
    _autostart_busy[0] = True
    try:
        if on:
            exe, args, wd = _launch_command()
            arg_part = f" -Argument '{_psq(args)}'" if args else ""
            cmd = (
                "$u = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; "
                f"$a = New-ScheduledTaskAction -Execute '{_psq(exe)}'{arg_part} "
                f"-WorkingDirectory '{_psq(wd)}'; "
                "$t = New-ScheduledTaskTrigger -AtLogOn -User $u; "
                "$t.Delay = 'PT15S'; "
                "$p = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive "
                "-RunLevel Highest; "
                "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries "
                "-DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) "
                "-MultipleInstances IgnoreNew; "
                f"Register-ScheduledTask -TaskName '{_psq(_TASK_NAME)}' -Action $a "
                "-Trigger $t -Principal $p -Settings $s -Description "
                "'Starts SpareNet when you sign in. Remove it from SpareNet''s "
                "settings panel.' -Force | Out-Null")
        else:
            cmd = (f"Unregister-ScheduledTask -TaskName '{_psq(_TASK_NAME)}' "
                   "-Confirm:$false -ErrorAction SilentlyContinue; exit 0")
        ok = _ps(cmd, timeout=20)
        state_now = autostart_query()
        log.info("Start with Windows %s %s", "on:" if on else "off:",
                 "done" if (ok and state_now == on) else "FAILED")
        return ok and state_now == on
    finally:
        _autostart_busy[0] = False


# ═══════════════════════════════════════════════════════════════
#  UPDATE CHECK (off unless the user turns it on)
#
#  Once a day at most, one HTTPS request to GitHub's public API for the latest
#  release of this project.  Nothing is sent but the request itself; nothing
#  is downloaded or installed.  A newer version only produces a line in the
#  settings panel with a link to the download page.
# ═══════════════════════════════════════════════════════════════
UPDATE_CHECK_SECS = 24 * 3600
_update_info: dict = {"latest": None, "url": None}


def _ver_tuple(v: str) -> tuple:
    out = []
    for part in str(v).strip().lstrip("vV").split("."):
        num = "".join(ch for ch in part if ch.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out + [0] * (3 - len(out)))


def _check_for_update() -> None:
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    req = urllib.request.Request(url, headers={
        "User-Agent": f"SpareNet/{APP_VERSION}",
        "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception as ex:
        log.info("Update check: could not reach GitHub (%s)", ex)
        return
    tag = str(data.get("tag_name") or "")
    if tag and _ver_tuple(tag) > _ver_tuple(APP_VERSION):
        _update_info["latest"] = tag.lstrip("vV")
        _update_info["url"] = str(data.get("html_url") or
                                  f"https://github.com/{GITHUB_REPO}/releases")
        log.info("Update check: version %s is available (this is %s)",
                 _update_info["latest"], APP_VERSION)
    else:
        log.info("Update check: up to date (%s)", APP_VERSION)


def extras_thread() -> None:
    """The once-a-day update check and the periodic save of today's figures."""
    last_save = time.monotonic()
    while not stop_event.is_set():
        try:
            cfg = _load_cfg()
            if cfg.get("update_check") is True:
                last = float(cfg.get("update_checked_at") or 0)
                if time.time() - last >= UPDATE_CHECK_SECS:
                    _check_for_update()
                    stamp = time.time()
                    _cfg_update(lambda c: c.__setitem__("update_checked_at", stamp))
            if time.monotonic() - last_save >= 300:
                last_save = time.monotonic()
                _today_save()
        except Exception as ex:
            log.debug("extras thread: %s", ex)
        stop_event.wait(60)


# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT + SINGLE-INSTANCE MUTEX
# ═══════════════════════════════════════════════════════════════
_MUTEX_HANDLE = None
_ERROR_ACCESS_DENIED  = 5
_ERROR_ALREADY_EXISTS = 183


def enforce_single_instance() -> None:
    """Exit if another copy is already running.

    The error code is read through use_last_error.  ctypes.windll's own
    GetLastError() is a second foreign call, and anything ctypes or the
    interpreter does in between may overwrite the value it is meant to read.
    ACCESS_DENIED counts as "already running" too: it is what CreateMutex
    returns when the mutex exists but belongs to a copy started by another
    account on the same machine.
    """
    global _MUTEX_HANDLE
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    k32.CreateMutexW.restype  = ctypes.c_void_p
    ctypes.set_last_error(0)
    _MUTEX_HANDLE = k32.CreateMutexW(None, False, "Global\\NetworkHUD_Instance_Lock")
    err = ctypes.get_last_error()
    if err in (_ERROR_ALREADY_EXISTS, _ERROR_ACCESS_DENIED):
        log.info("Another copy of SpareNet is already running – this one exits")
        sys.exit(0)
    if not _MUTEX_HANDLE:
        log.warning("Single-instance lock unavailable (error %d) – continuing", err)


def _bootstrap() -> None:
    """Everything at startup that touches hardware, the registry or the config.

    This all used to run at import time, at module level — which is to say
    BEFORE the single-instance check at the bottom of the file.  Launching a
    second copy while one was running therefore re-enabled adapters, re-ran
    discovery and rewrote the config underneath the first copy before
    discovering it should not be running at all; in particular it rewrote the
    re-enable list the running copy's deadman depends on.  Now it runs only
    in the one copy that holds the lock, and importing the file (to test the
    pure functions, say) changes nothing on the machine.
    """
    global WIFI_NAME, ETH_NAME, USB_NAME, USB_IS_WIFI
    log.info("SpareNet %s starting (pid %d, %s)", APP_VERSION, os.getpid(),
             "packaged build" if _IS_FROZEN else sys.executable)
    _saver_on[0] = _load_cfg().get("phone_data_saver", True) is not False
    log.info("Phone data saver: %s", "on" if _saver_on[0] else "off")
    threading.Thread(target=autostart_query, name="autostart_query",
                     daemon=True).start()
    _restore_saved_profile()
    _IPV6_FOLLOW[0] = _load_cfg().get("ipv6") == "follow"
    log.info("IPv6: %s", "follows the active link (\"ipv6\": \"follow\")" if _IPV6_FOLLOW[0]
             else "switched off on managed adapters while running (default)")
    _prestart_tether_helper()
    _restore_adapters_we_disabled()
    names = auto_discover_adapters()
    if names is None:
        pins = _load_cfg().get("roles")
        names = _role_names({}, pins if isinstance(pins, dict) else {})
        log.warning("Adapter inventory failed at startup – using the remembered "
                    "names %s until the hot-plug thread can take a fresh one",
                    list(names))
    with state_lock:
        WIFI_NAME, ETH_NAME, USB_NAME = names
        # Start on the first role that actually has hardware, in priority
        # order, rather than on a Wi-Fi slot that may be empty.
        set_primary(_load_cfg().get("primary_role"), persist=False)
        first = next((k for k in _auto_order() if k in _RUNTIME_ROLES), "wifi")
        state["active_target"] = _role_name(first)
    USB_IS_WIFI = _usb_role_is_wifi()
    _role_mac_seen.update({r: str(a.get("mac") or "")
                           for r, a in _RUNTIME_ROLES.items() if a.get("mac")})


if __name__ == "__main__":
    # Belt and braces.  The module-level guard near the top has already exited
    # any unelevated copy, so this can normally only be reached with admin
    # rights — but it costs nothing.
    if not shell32.IsUserAnAdmin():
        _relaunch_elevated()
        sys.exit()
    enforce_single_instance()
    _bootstrap()
    create_ui()