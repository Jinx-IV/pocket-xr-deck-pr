"""Focused tests for uinput Type-B multi-touch digitizer and RTSP featureFlags wiring."""
import struct
import tempfile
import threading

from pocketxr.host import inputs, server


def _pkt(kind, body):
    return struct.pack(">I", 4 + len(body)) + struct.pack("<I", kind) + body


def _touch_pkt(event_type, pointer_id, x, y, pressure=1.0, major=0.02, minor=0.01, rotation=inputs.TOUCH_ROT_UNKNOWN):
    body = inputs._TOUCH_FMT.pack(event_type, 0, rotation, pointer_id, x, y, pressure, major, minor)
    return _pkt(inputs.TOUCH, body)


class _FakeDev:
    def __init__(self):
        self.events = []
        self.closed = False

    def emit(self, events):
        self.events.append(events)

    def close(self):
        self.closed = True


class _FakeHost:
    def __init__(self, folder, inputs_obj):
        self.name = "jinx-test"
        self.log = lambda _msg: None
        self.codecs = ["h264", "hevc"]
        self.codec_support = 0x101
        self.inputs = inputs_obj
        self.layout = type("L", (), {
            "desktop": lambda self: (0, 0, 2560, 1600),
            "refresh": lambda self, place=False: None,
            "area": lambda self, name: (0, 0, 2560, 1600),
        })()
        self.identity = type("I", (), {
            "folder": folder,
            "cert_pem": "",
            "count": lambda self: 0,
            "unique_id": lambda self, p: f"UID-{p}",
        })()
        self.pins = None
        self.tls = None

    @property
    def ports(self):
        return [s.http_port for s in self.screens]


def _make_touch_inputs(port=49989):
    obj = inputs.Inputs(lambda _msg: None, desktop=lambda: (0, 0, 2560, 1600), screen_ports=[port])
    dev = _FakeDev()
    obj.keyboard = _FakeDev()
    obj.mouse = _FakeDev()
    obj.pointer = _FakeDev()
    obj.touch_devices = {port: dev}
    obj._touch_names = {port: f"Pocket XR host touch {port}"}
    obj.touch = dev
    return obj, dev


def test_touch_down_move_up_and_cancel_all():
    obj, dev = _make_touch_inputs(49989)
    area = (0, 0, 2560, 1600)

    obj.handle(_touch_pkt(inputs.TOUCH_DOWN, 7, 0.25, 0.5, pressure=0.8), area, screen_port=49989)
    down = {c: v for t, c, v in dev.events[-1] if t == inputs.EV_ABS}
    assert down[inputs.ABS_MT_SLOT] == 0
    assert down[inputs.ABS_MT_TRACKING_ID] >= 1
    assert abs(down[inputs.ABS_MT_POSITION_X] - round(0.25 * inputs.ABS_RANGE)) <= 1
    assert abs(down[inputs.ABS_MT_POSITION_Y] - round(0.5 * inputs.ABS_RANGE)) <= 1
    assert (inputs.EV_KEY, inputs.BTN_TOUCH, 1) in dev.events[-1]

    obj.handle(_touch_pkt(inputs.TOUCH_DOWN, 9, 0.75, 0.25), area, screen_port=49989)
    down2 = {c: v for t, c, v in dev.events[-1] if t == inputs.EV_ABS}
    assert down2[inputs.ABS_MT_SLOT] == 1

    obj.handle(_touch_pkt(inputs.TOUCH_MOVE, 7, 0.30, 0.40), area, screen_port=49989)
    move = {c: v for t, c, v in dev.events[-1] if t == inputs.EV_ABS}
    assert move[inputs.ABS_MT_SLOT] == 0
    assert inputs.ABS_MT_TRACKING_ID not in move

    obj.handle(_touch_pkt(inputs.TOUCH_UP, 7, 0.30, 0.40), area, screen_port=49989)
    assert (inputs.EV_ABS, inputs.ABS_MT_TRACKING_ID, -1) in dev.events[-1]
    assert (inputs.EV_KEY, inputs.BTN_TOUCH, 0) not in dev.events[-1]  # pointer 9 still down

    obj.handle(_touch_pkt(inputs.TOUCH_CANCEL_ALL, 0, 0.0, 0.0), area, screen_port=49989)
    assert (inputs.EV_ABS, inputs.ABS_MT_TRACKING_ID, -1) in dev.events[-1]
    assert (inputs.EV_KEY, inputs.BTN_TOUCH, 0) in dev.events[-1]


def test_touch_bound_output_uses_output_normalized_range():
    obj, dev = _make_touch_inputs(49989)
    obj._bound_outputs[49989] = "Virtual-pxr-49989"
    obj.handle(_touch_pkt(inputs.TOUCH_DOWN, 1, 0.5, 1.0), (1920, 0, 1280, 800), screen_port=49989)
    vals = {c: v for t, c, v in dev.events[-1] if t == inputs.EV_ABS}
    assert abs(vals[inputs.ABS_MT_POSITION_X] - round(0.5 * inputs.ABS_RANGE)) <= 1
    assert vals[inputs.ABS_MT_POSITION_Y] == inputs.ABS_RANGE


def test_rtsp_describe_advertises_feature_flags_from_touch_readiness():
    with tempfile.TemporaryDirectory() as tmp:
        obj, _ = _make_touch_inputs(49989)
        sc = server.Screen(_FakeHost(tmp, obj), 0, 49989)
        _, sdp, status = sc.rtsp("DESCRIBE", "rtsp://x", "")
        assert status == 200
        assert "a=x-ss-general.featureFlags:1\n" in sdp

        no_touch = inputs.Inputs(lambda _msg: None, desktop=lambda: (0, 0, 1920, 1080), screen_ports=[])
        sc2 = server.Screen(_FakeHost(tmp, no_touch), 0, 49989)
        _, sdp2, status2 = sc2.rtsp("DESCRIBE", "rtsp://x", "")
        assert status2 == 200
        assert "a=x-ss-general.featureFlags:0\n" in sdp2


def test_bind_touch_output_rejects_bad_names_and_rolls_back_on_error():
    obj, _ = _make_touch_inputs(49989)
    calls = []
    real_which = inputs.shutil.which
    real_run = inputs.subprocess.run
    inputs.shutil.which = lambda _name: "/usr/bin/busctl"

    def fake_run(args, **_kw):
        calls.append(args)
        if "devicesSysNames" in args:
            return type("R", (), {"returncode": 0, "stdout": 'as 1 "event19"'})()
        if args[-1] == "name":
            return type("R", (), {"returncode": 0, "stdout": 's "Pocket XR host touch 49989"'})()
        if args[-3:] == ["outputName", "s", "Virtual-pxr-49989"]:
            return type("R", (), {"returncode": 1, "stdout": ""})()
        return type("R", (), {"returncode": 0, "stdout": ""})()

    inputs.subprocess.run = fake_run
    try:
        assert obj.bind_touch_output(49989, "--bad") is False
        assert obj.bind_touch_output(49989, "Virtual-pxr-49989") is False
        assert any(c[-3:] == ["mapToWorkspace", "b", "true"] for c in calls if "set-property" in c)
        assert 49989 not in obj._bound_outputs
    finally:
        inputs.shutil.which = real_which
        inputs.subprocess.run = real_run


def test_bind_touch_output_abort_on_release_touches():
    obj, _ = _make_touch_inputs(49989)
    calls = []
    real_which = inputs.shutil.which
    real_run = inputs.subprocess.run
    inputs.shutil.which = lambda _name: "/usr/bin/busctl"

    def fake_run(args, **_kw):
        calls.append(args)
        if "devicesSysNames" in args:
            return type("R", (), {"returncode": 0, "stdout": 'as 1 "event19"'})()
        if args[-1] == "name":
            return type("R", (), {"returncode": 0, "stdout": 's "Pocket XR host touch 49989"'})()
        if args[-3:] == ["mapToWorkspace", "b", "false"]:
            obj.release_touches(49989)
        return type("R", (), {"returncode": 0, "stdout": ""})()

    inputs.subprocess.run = fake_run
    try:
        assert obj.bind_touch_output(49989, "Virtual-pxr-49989") is False
        assert 49989 not in obj._bound_outputs
        assert any(c[-3:] == ["mapToWorkspace", "b", "true"] for c in calls if "set-property" in c)
    finally:
        inputs.shutil.which = real_which
        inputs.subprocess.run = real_run


def test_screen_stop_releases_touches_for_port():
    with tempfile.TemporaryDirectory() as tmp:
        released = []
        fake_in = type("I", (), {"release_touches": lambda self, p: released.append(p)})()
        sc = server.Screen(_FakeHost(tmp, fake_in), 0, 49989)
        sess = server.Session()
        sc._stop(sess, "test")
        assert released == [49989]


def test_screen_placed_binds_touch_output():
    with tempfile.TemporaryDirectory() as tmp:
        bound = []
        centred = []
        fake_in = type("I", (), {
            "bind_touch_output": lambda self, p, name: bound.append((p, name)),
            "centre": lambda self, area: centred.append(area),
        })()
        sc = server.Screen(_FakeHost(tmp, fake_in), 0, 49989)
        sess = server.Session()
        sess.own = True
        sess.started = 0.0
        real_close = server.desktop.close_display_switch
        server.desktop.close_display_switch = lambda _log: None
        try:
            sc._placed(sess, "Virtual-pxr-49989")
        finally:
            server.desktop.close_display_switch = real_close
        assert bound == [(49989, "Virtual-pxr-49989")]
        assert centred == [(0, 0, 2560, 1600)]


def test_host_set_count_ensures_touch_port():
    with tempfile.TemporaryDirectory() as tmp:
        ensured = []
        fake_in = type("I", (), {"ensure_touch_port": lambda self, p: ensured.append(p)})()
        h = _FakeHost(tmp, fake_in)
        h.screens = []
        h.busy = set()
        h.change = threading.Lock()
        real_start, real_stop = server.Screen.start, server.Screen.stop
        server.Screen.start = lambda self: None
        server.Screen.stop = lambda self: None
        try:
            changed = server.Host.set_count(h, 2)
        finally:
            server.Screen.start, server.Screen.stop = real_start, real_stop
        assert changed is True
        assert sorted(ensured) == sorted(server.screens.ports(2))


def test_touch_orphan_move_ignored_and_pressure_clamped():
    obj, dev = _make_touch_inputs(49989)
    area = (0, 0, 2560, 1600)
    # Orphan MOVE without prior DOWN must NOT allocate a slot or emit BTN_TOUCH.
    obj.handle(_touch_pkt(inputs.TOUCH_MOVE, 42, 0.5, 0.5), area, screen_port=49989)
    assert dev.events == []
    # Huge float pressure/major/minor must clamp safely to 255 without OverflowError.
    obj.handle(_touch_pkt(inputs.TOUCH_DOWN, 7, 0.5, 0.5, pressure=1e38, major=1e38, minor=1e38), area, screen_port=49989)
    vals = {c: v for t, c, v in dev.events[-1] if t == inputs.EV_ABS}
    assert vals[inputs.ABS_MT_PRESSURE] == 255
    assert vals[inputs.ABS_MT_TOUCH_MAJOR] == 255
    assert vals[inputs.ABS_MT_TOUCH_MINOR] == 255


def test_screen_placed_skips_stale_session():
    with tempfile.TemporaryDirectory() as tmp:
        bound = []
        released = []
        fake_in = type("I", (), {
            "bind_touch_output": lambda self, p, name: bound.append((p, name)),
            "release_touches": lambda self, p: released.append(p),
            "centre": lambda self, area: None,
        })()
        sc = server.Screen(_FakeHost(tmp, fake_in), 0, 49989)
        sess = server.Session()
        sess.own = True
        sess.stopped = True
        sc.session = sess
        sc._placed(sess, "Virtual-pxr-49989")
        assert bound == []

