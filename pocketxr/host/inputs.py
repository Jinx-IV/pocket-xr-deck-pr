"""The phone's mouse, wheel, keys and text, from the control stream's input messages (moonlight-common-c's Input.h: a
big-endian size, a little-endian type, then the packet), made into Linux input through uinput, as Sunshine does on
Linux (GPLv3). SteamOS gives the signed-in user /dev/uinput.

Three devices plus a direct multi-touch digitizer: a keyboard, a mouse (relative moves, buttons, wheels), an
absolute pointer, and a Type-B multi-touch touchscreen whose range covers the whole desktop (every screen and virtual
output; KWin maps absolute/direct devices over that, or per-output when bound), so a position on the phone lands on
its PC screen's own virtual output.
"""
import math
import os
import re
import shutil
import struct
import subprocess
import threading
import time

# ---- the protocol ----

KEY_DOWN, KEY_UP, ABS_MOVE, REL_MOVE, BUTTON_DOWN, BUTTON_UP, SCROLL, TEXT, HSCROLL, TOUCH = \
    0x03, 0x04, 0x05, 0x07, 0x08, 0x09, 0x0A, 0x17, 0x55000001, 0x55000002
TOUCH_HOVER, TOUCH_DOWN, TOUCH_UP, TOUCH_MOVE, TOUCH_CANCEL, TOUCH_BUTTON_ONLY, TOUCH_HOVER_LEAVE, TOUCH_CANCEL_ALL = \
    0, 1, 2, 3, 4, 5, 6, 7
_TOUCH_FMT = struct.Struct("<BBHIfffff")


def parse(data):
    """The input packets in one control message's input payload: [(type, packet bytes)]."""
    out = []
    at = 0
    while len(data) - at >= 8:
        size = struct.unpack_from(">I", data, at)[0]  # excluding this field
        if size < 4 or at + 4 + size > len(data):
            break
        kind = struct.unpack_from("<I", data, at + 4)[0]
        out.append((kind, bytes(data[at + 8:at + 4 + size])))
        at += 4 + size
    return out


# ---- Linux input codes ----

EV_SYN, EV_KEY, EV_REL, EV_ABS = 0, 1, 2, 3
REL_X, REL_Y, REL_HWHEEL, REL_WHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES = 0, 1, 6, 8, 11, 12
ABS_X, ABS_Y = 0, 1
ABS_MT_SLOT, ABS_MT_TOUCH_MAJOR, ABS_MT_TOUCH_MINOR, ABS_MT_ORIENTATION = 0x2F, 0x30, 0x31, 0x34
ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_TRACKING_ID, ABS_MT_PRESSURE = 0x35, 0x36, 0x39, 0x3A
BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA, BTN_TOUCH = 0x110, 0x111, 0x112, 0x113, 0x114, 0x14A
INPUT_PROP_DIRECT = 0x01
ABS_RANGE = 65535
MAX_TOUCH_SLOTS = 10
TOUCH_ROT_UNKNOWN = 0xFFFF

# Windows virtual keys (the phone sends US-layout key codes) to Linux key codes, as Sunshine's keyboard table.
VK_TO_KEY = {
    0x08: 14, 0x09: 15, 0x0C: 0, 0x0D: 28, 0x10: 42, 0x11: 29, 0x12: 56, 0x13: 119, 0x14: 58, 0x1B: 1, 0x20: 57,
    0x21: 104, 0x22: 109, 0x23: 107, 0x24: 102, 0x25: 105, 0x26: 103, 0x27: 106, 0x28: 108, 0x2C: 99, 0x2D: 110,
    0x2E: 111, 0x2F: 138,
    0x30: 11, 0x31: 2, 0x32: 3, 0x33: 4, 0x34: 5, 0x35: 6, 0x36: 7, 0x37: 8, 0x38: 9, 0x39: 10,
    0x41: 30, 0x42: 48, 0x43: 46, 0x44: 32, 0x45: 18, 0x46: 33, 0x47: 34, 0x48: 35, 0x49: 23, 0x4A: 36, 0x4B: 37,
    0x4C: 38, 0x4D: 50, 0x4E: 49, 0x4F: 24, 0x50: 25, 0x51: 16, 0x52: 19, 0x53: 31, 0x54: 20, 0x55: 22, 0x56: 47,
    0x57: 17, 0x58: 45, 0x59: 21, 0x5A: 44,
    0x5B: 125, 0x5C: 126, 0x5D: 127, 0x5F: 142,
    0x60: 82, 0x61: 79, 0x62: 80, 0x63: 81, 0x64: 75, 0x65: 76, 0x66: 77, 0x67: 71, 0x68: 72, 0x69: 73,
    0x6A: 55, 0x6B: 78, 0x6C: 121, 0x6D: 74, 0x6E: 83, 0x6F: 98,
    0x70: 59, 0x71: 60, 0x72: 61, 0x73: 62, 0x74: 63, 0x75: 64, 0x76: 65, 0x77: 66, 0x78: 67, 0x79: 68, 0x7A: 87,
    0x7B: 88, 0x7C: 183, 0x7D: 184, 0x7E: 185, 0x7F: 186, 0x80: 187, 0x81: 188, 0x82: 189, 0x83: 190, 0x84: 191,
    0x85: 192, 0x86: 193, 0x87: 194,
    0x90: 69, 0x91: 70,
    0xA0: 42, 0xA1: 54, 0xA2: 29, 0xA3: 97, 0xA4: 56, 0xA5: 100,
    0xA6: 158, 0xA7: 159, 0xA8: 173, 0xA9: 128, 0xAA: 217, 0xAB: 156, 0xAC: 172,
    0xAD: 113, 0xAE: 114, 0xAF: 115, 0xB0: 163, 0xB1: 165, 0xB2: 166, 0xB3: 164,
    0xBA: 39, 0xBB: 13, 0xBC: 51, 0xBD: 12, 0xBE: 52, 0xBF: 53, 0xC0: 41,
    0xDB: 26, 0xDC: 43, 0xDD: 27, 0xDE: 40, 0xE2: 86,
}

# Text the phone types, on a US layout: (key, with shift).
_US = {}
for _c, _k in zip("1234567890", [2, 3, 4, 5, 6, 7, 8, 9, 10, 11]):
    _US[_c] = (_k, False)
for _c, _k in zip("!@#$%^&*()", [2, 3, 4, 5, 6, 7, 8, 9, 10, 11]):
    _US[_c] = (_k, True)
for _c, _k in zip("qwertyuiop", [16, 17, 18, 19, 20, 21, 22, 23, 24, 25]):
    _US[_c] = (_k, False)
    _US[_c.upper()] = (_k, True)
for _c, _k in zip("asdfghjkl", [30, 31, 32, 33, 34, 35, 36, 37, 38]):
    _US[_c] = (_k, False)
    _US[_c.upper()] = (_k, True)
for _c, _k in zip("zxcvbnm", [44, 45, 46, 47, 48, 49, 50]):
    _US[_c] = (_k, False)
    _US[_c.upper()] = (_k, True)
for _c, _k, _s in [(" ", 57, False), ("\n", 28, False), ("\t", 15, False), ("-", 12, False), ("_", 12, True),
                   ("=", 13, False), ("+", 13, True), ("[", 26, False), ("{", 26, True), ("]", 27, False),
                   ("}", 27, True), ("\\", 43, False), ("|", 43, True), (";", 39, False), (":", 39, True),
                   ("'", 40, False), ('"', 40, True), ("`", 41, False), ("~", 41, True), (",", 51, False),
                   ("<", 51, True), (".", 52, False), (">", 52, True), ("/", 53, False), ("?", 53, True)]:
    _US[_c] = (_k, _s)
KEY_LEFTSHIFT = 42


def text_keys(text):
    """(key, shift) for each character of [text] typed on a US layout; characters with no key are left out."""
    return [_US[c] for c in text if c in _US]


# ---- uinput ----

UI_SET_EVBIT, UI_SET_KEYBIT, UI_SET_RELBIT, UI_SET_ABSBIT, UI_SET_PROPBIT = \
    0x40045564, 0x40045565, 0x40045566, 0x40045567, 0x4004556E
UI_DEV_CREATE, UI_DEV_DESTROY = 0x5501, 0x5502


class UinputDevice:
    def __init__(self, name, keys=(), rels=(), abs_range=None, abs_axes=None, props=()):
        import fcntl  # Linux only (the tests run elsewhere too)
        self.fcntl = fcntl
        self.fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
        try:
            fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_SYN)
            if keys:
                fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_KEY)
                for k in keys:
                    fcntl.ioctl(self.fd, UI_SET_KEYBIT, k)
            if rels:
                fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_REL)
                for r in rels:
                    fcntl.ioctl(self.fd, UI_SET_RELBIT, r)
            absmax = [0] * 64
            absmin = [0] * 64
            if abs_range or abs_axes:
                fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_ABS)
                if abs_range:
                    for a in (ABS_X, ABS_Y):
                        fcntl.ioctl(self.fd, UI_SET_ABSBIT, a)
                        absmax[a] = abs_range
                if abs_axes:
                    for a, (lo, hi) in abs_axes.items():
                        fcntl.ioctl(self.fd, UI_SET_ABSBIT, a)
                        absmin[a] = lo
                        absmax[a] = hi
            for prop in props:
                fcntl.ioctl(self.fd, UI_SET_PROPBIT, prop)
            # struct uinput_user_dev: name[80], input_id (bustype, vendor, product, version), ff_effects_max,
            # absmax[64], absmin[64], absfuzz[64], absflat[64]
            dev = struct.pack("80sHHHHi", name.encode()[:79], 0x06, 0x1209, 0x5058, 1, 0)
            dev += struct.pack("64i", *absmax) + struct.pack("64i", *absmin) + struct.pack("64i", *([0] * 64)) * 2
            os.write(self.fd, dev)
            fcntl.ioctl(self.fd, UI_DEV_CREATE)
        except OSError:
            os.close(self.fd)
            raise

    def emit(self, events):
        """[(type, code, value)], then a sync."""
        now = time.time()
        sec, usec = int(now), int((now % 1) * 1e6)
        data = b"".join(struct.pack("llHHi", sec, usec, t, c, v) for t, c, v in events)
        data += struct.pack("llHHi", sec, usec, EV_SYN, 0, 0)
        try:
            os.write(self.fd, data)
        except BlockingIOError:
            if any(t == EV_KEY or (t == EV_ABS and c == ABS_MT_TRACKING_ID) for t, c, _ in events):
                import select
                select.select([], [self.fd], [], 0.005)
                try:
                    os.write(self.fd, data)
                except BlockingIOError:
                    pass

    def close(self):
        try:
            self.fcntl.ioctl(self.fd, UI_DEV_DESTROY)
        except OSError:
            pass
        os.close(self.fd)


_BUTTONS = {1: BTN_LEFT, 2: BTN_MIDDLE, 3: BTN_RIGHT, 4: BTN_SIDE, 5: BTN_EXTRA}


_TOUCH_AXES = {
    ABS_MT_SLOT: (0, MAX_TOUCH_SLOTS - 1),
    ABS_MT_TRACKING_ID: (0, ABS_RANGE),
    ABS_MT_POSITION_X: (0, ABS_RANGE),
    ABS_MT_POSITION_Y: (0, ABS_RANGE),
    ABS_MT_PRESSURE: (0, 255),
    ABS_MT_TOUCH_MAJOR: (0, 255),
    ABS_MT_TOUCH_MINOR: (0, 255),
    ABS_MT_ORIENTATION: (-90, 90),
}


def _clamp01(value):
    if not math.isfinite(value):
        return None
    return min(max(value, 0.0), 1.0)


def _norm_u8(value, default=0):
    if not math.isfinite(value) or value <= 0.0:
        return default
    return max(1 if default else 0, min(255, int(round(min(value, 1.0) * 255))))


def _touch_orientation(rotation):
    if rotation == TOUCH_ROT_UNKNOWN:
        return 0
    angle = int(rotation) % 360
    if 90 < angle < 270:
        return 180 - angle
    if angle > 269:
        return angle - 360
    return angle


class Inputs:
    """The keyboard, mouse, absolute pointer, and direct multi-touch touchscreen(s) shared by every PC screen."""

    def __init__(self, log=print, desktop=lambda: (0, 0, 1920, 1080), screen_ports=()):
        self.log = log
        self.desktop = desktop  # the whole desktop's (x, y, w, h), logical pixels
        self.lock = threading.Lock()
        self._dbus_lock = threading.RLock()
        self.keyboard = self.mouse = self.pointer = self.touch = None
        self.failed = False
        self.sent = 0
        self.wheel = [0, 0]
        self.pos = None  # where the pointer was put last, desktop pixels
        self.last_abs = None
        self.screen_ports = list(dict.fromkeys(int(p) for p in screen_ports if p is not None))
        self.touch_devices = {}  # int port | None -> UinputDevice
        self._touch_names = {}  # int port | None -> str
        self.touch_slots = {}  # legacy/default slot map keyed by None (Moonlight pointerId -> Linux MT slot)
        self._touch_slots_by_port = {None: self.touch_slots}
        self._bound_outputs = {}  # int port | None -> KWin outputName
        self._bound_events = {}  # int port | None -> KWin eventN sysname
        self._bind_gen = {}  # int port | None -> monotonic bind generation
        self.touch_tracking_id = 1
        self._stop_event = threading.Event()
        self._closed = False

    @property
    def has_touch(self):
        return bool(self.touch_devices) or self.touch is not None

    def has_touch_for(self, port):
        with self.lock:
            return (port in self.touch_devices) or (None in self.touch_devices) or (self.touch is not None and not self.touch_devices)

    @staticmethod
    def _touch_device_name(port):
        return "Pocket XR host touch %d" % port if port is not None else "Pocket XR host touch"

    def _resolve_touch_locked(self, port=None):
        if port is not None and port in self.touch_devices:
            return port, self.touch_devices[port]
        if None in self.touch_devices:
            return None, self.touch_devices[None]
        if self.touch is not None and not self.touch_devices:
            return None, self.touch
        return None, None

    def _slots_for_locked(self, key):
        if key is None:
            return self.touch_slots
        return self._touch_slots_by_port.setdefault(key, {})

    def _create_touch_device_locked(self, port):
        name = self._touch_device_name(port)
        dev = UinputDevice(name, keys=[BTN_TOUCH], abs_axes=_TOUCH_AXES, props=[INPUT_PROP_DIRECT])
        self.touch_devices[port] = dev
        self._touch_names[port] = name
        self._slots_for_locked(port)
        if self.touch is None:
            self.touch = dev
        return dev

    def start(self):
        """The devices made now, at the host's start: KWin takes a moment to open a new device, and what it is sent
        before then is lost."""
        with self.lock:
            return self._devices()

    def _devices(self):
        if self._closed or self.failed:
            return False
        if self.keyboard:
            return True
        created = []
        try:
            self.keyboard = UinputDevice("Pocket XR host keyboard", keys=sorted(set(VK_TO_KEY.values()) - {0}))
            created.append(self.keyboard)
            self.mouse = UinputDevice("Pocket XR host mouse", keys=list(_BUTTONS.values()),
                                      rels=[REL_X, REL_Y, REL_WHEEL, REL_HWHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES])
            created.append(self.mouse)
            self.pointer = UinputDevice("Pocket XR host pointer", keys=list(_BUTTONS.values()), abs_range=ABS_RANGE)
            created.append(self.pointer)
        except OSError as e:
            for d in created:
                try:
                    d.close()
                except OSError:
                    pass
            self.keyboard = self.mouse = self.pointer = None
            self.failed = True
            self.log("host: no input: /dev/uinput: %s" % e)
            return False
        self._init_touch_devices_locked()
        return True

    def _init_touch_devices_locked(self):
        targets = list(self.screen_ports) if self.screen_ports else [None]
        for port in targets:
            try:
                self._create_touch_device_locked(port)
            except OSError as e:
                self.log("host: no touch for %s: %s" % (port, e))
                continue
        if self.touch_devices:
            self.log("host: input devices made (uinput + multi-touch)")
        else:
            self.log("host: input devices made (uinput, no touch)")

    def ensure_touch_port(self, port):
        """Creates a dedicated uinput touch digitizer for [port] if not yet present."""
        with self.lock:
            if self._closed or self.failed:
                return False
            p = int(port)
            if p not in self.screen_ports:
                self.screen_ports.append(p)
            if not self.keyboard:
                return self._devices() and (p in self.touch_devices)
            if p in self.touch_devices:
                return True
            try:
                self._create_touch_device_locked(p)
                self.log("host: added touch digitizer for port %d" % p)
                return True
            except OSError as e:
                self.log("host: no touch for %d: %s" % (p, e))
                return False

    def _is_inactive(self):
        return self._stop_event.is_set() or self._closed

    def _bump_bind_gen_locked(self, key):
        nxt = self._bind_gen.get(key, 0) + 1
        self._bind_gen[key] = nxt
        return nxt

    def _is_bind_aborted(self, key, gen):
        if self._is_inactive():
            return True
        if gen is None:
            return False
        with self.lock:
            return self._bind_gen.get(key, 0) != gen

    @staticmethod
    def _reset_kwin_touch_event(busctl, ev):
        if not busctl or not ev:
            return
        obj_path = "/org/kde/KWin/InputDevice/" + ev
        for prop in (("outputName", "s", ""), ("mapToWorkspace", "b", "true")):
            try:
                subprocess.run(
                    [busctl, "--user", "set-property", "org.kde.KWin",
                     obj_path, "org.kde.KWin.InputDevice", *prop],
                    capture_output=True, text=True, timeout=2,
                )
            except (OSError, subprocess.SubprocessError):
                pass

    def _find_kwin_touch_event(self, busctl, expected):
        res = subprocess.run(
            [busctl, "--user", "get-property", "org.kde.KWin", "/org/kde/KWin/InputDevice",
             "org.kde.KWin.InputDeviceManager", "devicesSysNames"],
            capture_output=True, text=True, timeout=2,
        )
        if res.returncode != 0:
            return None, False
        for ev in res.stdout.replace('"', "\n").splitlines():
            if self._is_inactive():
                return None, False
            if not re.fullmatch(r"event[0-9]{1,6}", ev):
                continue
            nr = subprocess.run(
                [busctl, "--user", "get-property", "org.kde.KWin",
                 "/org/kde/KWin/InputDevice/" + ev, "org.kde.KWin.InputDevice", "name"],
                capture_output=True, text=True, timeout=2,
            )
            if nr.returncode == 0 and nr.stdout.strip() == expected:
                return ev, True
        return None, True

    def _rollback_kwin_if_unowned(self, busctl, ev, key):
        with self.lock:
            newer_bound = key in self._bound_outputs
        if not newer_bound:
            self._reset_kwin_touch_event(busctl, ev)

    def _apply_kwin_touch_output(self, busctl, ev, dev_name, output_name, key, gen=None):
        with self._dbus_lock:
            if self._is_bind_aborted(key, gen):
                return False
            obj_path = "/org/kde/KWin/InputDevice/" + ev
            r1 = subprocess.run(
                [busctl, "--user", "set-property", "org.kde.KWin",
                 obj_path, "org.kde.KWin.InputDevice", "mapToWorkspace", "b", "false"],
                capture_output=True, text=True, timeout=2,
            )
            if r1.returncode != 0:
                self.log("host: KWin touch bind failed for %s (%s -> %s): rc=(%d,-1)" % (
                    dev_name, ev, output_name, r1.returncode))
                return False
            if self._is_bind_aborted(key, gen):
                self._rollback_kwin_if_unowned(busctl, ev, key)
                return False
            r2 = subprocess.run(
                [busctl, "--user", "set-property", "org.kde.KWin",
                 obj_path, "org.kde.KWin.InputDevice", "outputName", "s", output_name],
                capture_output=True, text=True, timeout=2,
            )
            if r2.returncode != 0:
                self._rollback_kwin_if_unowned(busctl, ev, key)
                self.log("host: KWin touch bind failed for %s (%s -> %s): rc=(0,%d)" % (
                    dev_name, ev, output_name, r2.returncode))
                return False
            committed = False
            with self.lock:
                if not self._closed and (gen is None or self._bind_gen.get(key, 0) == gen):
                    self._bound_outputs[key] = output_name
                    self._bound_events[key] = ev
                    committed = True
            if not committed:
                self._rollback_kwin_if_unowned(busctl, ev, key)
                return False
            self.log("host: KWin touch %s (%s) bound to %s (mapToWorkspace=false)" % (dev_name, ev, output_name))
            return True

    def bind_touch_output(self, port, output_name):
        """Binds port's virtual touchscreen to KWin logical output [output_name] with mapToWorkspace=false."""
        if not isinstance(output_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", output_name):
            return False
        with self.lock:
            if self._is_inactive():
                return False
            key, dev = self._resolve_touch_locked(port)
            if dev is None:
                return False
            dev_name = self._touch_names.get(key, self._touch_device_name(key))
            gen = self._bump_bind_gen_locked(key)
        busctl = shutil.which("busctl")
        if not busctl:
            return False
        expected = 's "%s"' % dev_name
        try:
            for _ in range(20):
                if self._is_bind_aborted(key, gen):
                    return False
                ev, ok = self._find_kwin_touch_event(busctl, expected)
                if not ok:
                    return False
                if ev is not None:
                    return self._apply_kwin_touch_output(busctl, ev, dev_name, output_name, key, gen=gen)
                if self._stop_event.wait(0.25):
                    break
        except (OSError, subprocess.SubprocessError):
            return False
        return False

    def close(self):
        self._stop_event.set()
        with self.lock:
            self._closed = True
            self._release_touches_locked(None)
            seen = set()
            devs = []
            for d in [self.keyboard, self.mouse, self.pointer, self.touch, *self.touch_devices.values()]:
                if d is not None and id(d) not in seen:
                    seen.add(id(d))
                    devs.append(d)
            self.keyboard = self.mouse = self.pointer = self.touch = None
            self.touch_devices.clear()
            self._touch_names.clear()
            self._bound_outputs.clear()
            self._bound_events.clear()
        for d in devs:
            try:
                d.close()
            except OSError:
                pass

    def release_touches(self, port=None):
        """Cancels active touch slots for [port] (or all ports when None) and clears KWin output binding."""
        with self._dbus_lock:
            with self.lock:
                evs = self._release_touches_locked(port)
                inactive = self._is_inactive()
            if evs and not inactive:
                busctl = shutil.which("busctl")
                for ev in evs:
                    self._reset_kwin_touch_event(busctl, ev)

    def release_all_touches(self):
        """Cancels every active touch slot so KWin never retains a stuck finger after disconnect."""
        self.release_touches(None)

    def _release_touches_locked(self, port=None):
        if port is None:
            evs = list(dict.fromkeys(ev for ev in self._bound_events.values() if ev))
            for k in set(self._touch_slots_by_port.keys()) | set(self._bind_gen.keys()) | set(self._bound_outputs.keys()):
                self._bump_bind_gen_locked(k)
            self._bound_outputs.clear()
            self._bound_events.clear()
            for key in list(self._touch_slots_by_port.keys()):
                self._release_port_slots_locked(key)
            return evs
        key, _ = self._resolve_touch_locked(port)
        self._bump_bind_gen_locked(port)
        if key != port:
            self._bump_bind_gen_locked(key)
        self._bound_outputs.pop(port, None)
        self._bound_outputs.pop(key, None)
        ev1 = self._bound_events.pop(port, None)
        ev2 = self._bound_events.pop(key, None)
        self._release_port_slots_locked(key)
        return [ev for ev in dict.fromkeys((ev1, ev2)) if ev]

    def _release_port_slots_locked(self, key):
        dev = self.touch_devices.get(key) if key in self.touch_devices else (self.touch if key is None else None)
        slots = self._touch_slots_by_port.get(key)
        if not dev or not slots:
            return
        events = []
        for slot in slots.values():
            events += [(EV_ABS, ABS_MT_SLOT, slot), (EV_ABS, ABS_MT_TRACKING_ID, -1)]
        slots.clear()
        events.append((EV_KEY, BTN_TOUCH, 0))
        try:
            dev.emit(events)
        except OSError:
            pass

    def _release_all_touches_locked(self):
        self._release_touches_locked(None)

    def put(self, x, y):
        """The pointer to desktop position (x, y), logical pixels."""
        dx, dy, dw, dh = self.desktop()
        ax = max(0, min(ABS_RANGE, int(round((x - dx) * ABS_RANGE / max(1, dw - 1)))))
        ay = max(0, min(ABS_RANGE, int(round((y - dy) * ABS_RANGE / max(1, dh - 1)))))
        if (ax, ay) == self.last_abs:
            # The kernel drops a position equal to the device's last one, but the pointer may have moved since (the
            # Deck's own touchpad): one unit off first, so this one counts (20 Nov 2026: a centring that repeated the
            # last one did nothing).
            self.pointer.emit([(EV_ABS, ABS_X, ax - 1 if ax > 0 else ax + 1)])
        self.pointer.emit([(EV_ABS, ABS_X, ax), (EV_ABS, ABS_Y, ay)])
        self.last_abs = (ax, ay)
        self.pos = (x, y)

    def handle(self, payload, area, screen_port=None):
        """One control message's input payload, for a PC screen whose output is at [area] (x, y, w, h)."""
        with self.lock:
            if not self._devices():
                return
            for kind, p in parse(payload):
                try:
                    self._one(kind, p, area, screen_port=screen_port)
                    self.sent += 1
                except (OSError, struct.error) as e:
                    self.log("host: input 0x%x: %s" % (kind, e))

    def centre(self, area):
        with self.lock:
            if self._devices():
                x, y, w, h = area
                self.put(x + w / 2.0, y + h / 2.0)

    def _abs_move(self, p, area):
        if len(p) < 10:
            return
        ax, ay, aw, ah = area
        x, y, _, w, h = struct.unpack_from(">hhhhh", p)
        w, h = max(2, w + 1), max(2, h + 1)
        x, y = min(max(x, 0), w - 1), min(max(y, 0), h - 1)
        self.put(ax + x * (aw - 1) / (w - 1), ay + y * (ah - 1) / (h - 1))

    def _rel_move(self, p, area):
        if len(p) < 4:
            return
        ax, ay, aw, ah = area
        dx, dy = struct.unpack_from(">hh", p)
        # Kept inside this PC screen's output, so the pointer never wanders onto another screen.
        if self.pos and ax <= self.pos[0] < ax + aw and ay <= self.pos[1] < ay + ah:
            x, y = self.pos
        else:
            x, y = ax + aw / 2.0, ay + ah / 2.0
        self.put(min(max(x + dx, ax), ax + aw - 1), min(max(y + dy, ay), ay + ah - 1))

    def _button(self, kind, p):
        if len(p) < 1:
            return
        b = _BUTTONS.get(p[0])
        if b:
            self.pointer.emit([(EV_KEY, b, 1 if kind == BUTTON_DOWN else 0)])

    def _scroll(self, kind, p):
        if len(p) < 2:
            return
        amount = struct.unpack_from(">h", p)[0]
        i = 0 if kind == SCROLL else 1
        hi, lo = (REL_WHEEL_HI_RES, REL_WHEEL) if kind == SCROLL else (REL_HWHEEL_HI_RES, REL_HWHEEL)
        self.wheel[i] += amount
        events = [(EV_REL, hi, amount)]
        whole = int(self.wheel[i] / 120)
        if whole:
            self.wheel[i] -= whole * 120
            events.append((EV_REL, lo, whole))
        self.mouse.emit(events)

    def _key(self, kind, p):
        if len(p) < 4:
            return
        vk = struct.unpack_from("<h", p, 1)[0] & 0xFF
        key = VK_TO_KEY.get(vk)
        if key:
            self.keyboard.emit([(EV_KEY, key, 1 if kind == KEY_DOWN else 0)])

    def _text(self, p):
        if not p:
            return
        for key, shift in text_keys(p[:256].decode("utf-8", "replace")):
            ev = []
            if shift:
                ev.append((EV_KEY, KEY_LEFTSHIFT, 1))
            ev += [(EV_KEY, key, 1), (EV_KEY, key, 0)]
            if shift:
                ev.append((EV_KEY, KEY_LEFTSHIFT, 0))
            self.keyboard.emit(ev)

    def _alloc_touch_slot(self, slots):
        used = set(slots.values())
        return next((slot for slot in range(MAX_TOUCH_SLOTS) if slot not in used), None)

    def _touch_to_output_abs(self, x, y):
        nx, ny = _clamp01(x), _clamp01(y)
        if nx is None or ny is None:
            return None
        return int(round(nx * ABS_RANGE)), int(round(ny * ABS_RANGE))

    def _touch_to_desktop_abs(self, x, y, area):
        nx, ny = _clamp01(x), _clamp01(y)
        if nx is None or ny is None:
            return None
        ax, ay, aw, ah = area
        dx, dy, dw, dh = self.desktop()
        px = ax + nx * max(0, aw - 1)
        py = ay + ny * max(0, ah - 1)
        abs_x = max(0, min(ABS_RANGE, int(round((px - dx) * ABS_RANGE / max(1, dw - 1)))))
        abs_y = max(0, min(ABS_RANGE, int(round((py - dy) * ABS_RANGE / max(1, dh - 1)))))
        return abs_x, abs_y

    def _touch_release(self, pointer_id, key, dev):
        slots = self._slots_for_locked(key)
        slot = slots.pop(pointer_id, None)
        if slot is None:
            return
        events = [(EV_ABS, ABS_MT_SLOT, slot), (EV_ABS, ABS_MT_TRACKING_ID, -1)]
        if not slots:
            events.append((EV_KEY, BTN_TOUCH, 0))
        dev.emit(events)

    def _touch_contact(self, pointer_id, rotation, x, y, pressure, major, minor, area, key, dev, allow_new=True):
        if key in self._bound_outputs:
            coords = self._touch_to_output_abs(x, y)
        else:
            coords = self._touch_to_desktop_abs(x, y, area)
        if coords is None:
            return
        abs_x, abs_y = coords
        slots = self._slots_for_locked(key)
        slot = slots.get(pointer_id)
        is_new = slot is None
        if is_new and not allow_new:
            return
        was_empty = not slots
        events = []
        if is_new:
            slot = self._alloc_touch_slot(slots)
            if slot is None:
                return
            slots[pointer_id] = slot
            tid = self.touch_tracking_id
            self.touch_tracking_id = 1 if tid >= ABS_RANGE else tid + 1
            events += [(EV_ABS, ABS_MT_SLOT, slot), (EV_ABS, ABS_MT_TRACKING_ID, tid)]
        else:
            events.append((EV_ABS, ABS_MT_SLOT, slot))
        maj, minr = _norm_u8(major, default=0), _norm_u8(minor, default=0)
        events += [
            (EV_ABS, ABS_MT_POSITION_X, abs_x),
            (EV_ABS, ABS_MT_POSITION_Y, abs_y),
            (EV_ABS, ABS_MT_PRESSURE, _norm_u8(pressure, default=255)),
            (EV_ABS, ABS_MT_ORIENTATION, _touch_orientation(rotation)),
        ]
        if is_new or maj or minr:
            events += [(EV_ABS, ABS_MT_TOUCH_MAJOR, maj), (EV_ABS, ABS_MT_TOUCH_MINOR, minr)]
        if was_empty:
            events.append((EV_KEY, BTN_TOUCH, 1))
        dev.emit(events)

    def _touch(self, p, area, screen_port=None):
        key, dev = self._resolve_touch_locked(screen_port)
        if dev is None or len(p) < _TOUCH_FMT.size:
            return
        event_type, _, rotation, pointer_id, x, y, pressure, major, minor = _TOUCH_FMT.unpack_from(p, 0)
        if event_type in (TOUCH_UP, TOUCH_CANCEL, TOUCH_HOVER_LEAVE):
            self._touch_release(pointer_id, key, dev)
        elif event_type == TOUCH_CANCEL_ALL:
            self._release_port_slots_locked(key)
        elif event_type == TOUCH_DOWN:
            self._touch_contact(pointer_id, rotation, x, y, pressure, major, minor, area, key, dev, allow_new=True)
        elif event_type == TOUCH_MOVE:
            self._touch_contact(pointer_id, rotation, x, y, pressure, major, minor, area, key, dev, allow_new=False)

    def _one(self, kind, p, area, screen_port=None):
        if kind == ABS_MOVE:
            self._abs_move(p, area)
        elif kind == REL_MOVE:
            self._rel_move(p, area)
        elif kind in (BUTTON_DOWN, BUTTON_UP):
            self._button(kind, p)
        elif kind in (SCROLL, HSCROLL):
            self._scroll(kind, p)
        elif kind == TOUCH:
            self._touch(p, area, screen_port=screen_port)
        elif kind in (KEY_DOWN, KEY_UP):
            self._key(kind, p)
        elif kind == TEXT:
            self._text(p)
