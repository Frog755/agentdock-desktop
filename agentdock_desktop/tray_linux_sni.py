"""Pure-Python Linux native system tray via D-Bus StatusNotifierItem + com.canonical.dbusmenu.

Requires only `jeepney` (pure Python, zero C/GTK/Qt/Xlib extensions). Works on both X11 and
Wayland desktops (KDE Plasma, GNOME with AppIndicator extension, XFCE, Waybar/Hyprland, LXQt).
"""

from __future__ import annotations

import os
import queue
import select
import shutil
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Optional

from .tray_icons import render_status_argb_be

_SNI_PATH = "/StatusNotifierItem"
_MENU_PATH = "/MenuBar"
_SNI_IFACE = "org.kde.StatusNotifierItem"
_WATCHER_BUS = "org.kde.StatusNotifierWatcher"
_WATCHER_PATH = "/StatusNotifierWatcher"
_WATCHER_IFACE = "org.kde.StatusNotifierWatcher"
_MENU_IFACE = "com.canonical.dbusmenu"
_PROPS_IFACE = "org.freedesktop.DBus.Properties"
_INTROSPECT_IFACE = "org.freedesktop.DBus.Introspectable"
_NOTIFY_BUS = "org.freedesktop.Notifications"
_NOTIFY_PATH = "/org/freedesktop/Notifications"
_NOTIFY_IFACE = "org.freedesktop.Notifications"

_SNI_INTROSPECT_XML = """<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node name="/StatusNotifierItem">
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="data" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
  </interface>
  <interface name="org.kde.StatusNotifierItem">
    <method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus"><arg name="status" type="s"/></signal>
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="u" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
  </interface>
</node>"""

_MENU_INTROSPECT_XML = """<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node name="/MenuBar">
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="data" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
  </interface>
  <interface name="com.canonical.dbusmenu">
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/>
      <arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/>
      <arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/>
      <arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/>
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/>
      <arg name="needUpdate" type="b" direction="out"/>
    </method>
    <signal name="LayoutUpdated">
      <arg name="revision" type="u"/>
      <arg name="parent" type="i"/>
    </signal>
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
  </interface>
</node>"""

# Menu item IDs
_ID_STATUS = 1
_ID_SEP_1 = 2
_ID_OPEN = 3
_ID_COPY = 4
_ID_SEP_2 = 5
_ID_RESTART_BASE = 10
_ID_SEP_3 = 98
_ID_QUIT = 99


def set_linux_clipboard(text: str) -> bool:
    """Copy *text* to clipboard using native Wayland/X11 CLI tools (wl-copy / xclip / xsel)."""
    if not text:
        return False
    cmds: list[list[str]] = []
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        cmds.append(["wl-copy"])
    if shutil.which("xclip"):
        cmds.append(["xclip", "-selection", "clipboard"])
    if shutil.which("xsel"):
        cmds.append(["xsel", "--clipboard", "--input"])
    for argv in cmds:
        try:
            r = subprocess.run(
                argv,
                input=text.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            )
            if r.returncode == 0:
                return True
        except Exception:
            continue
    return False


def sni_available() -> tuple[bool, str]:
    """Return (available, reason) for the pure-Python jeepney D-Bus SNI backend."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False, "no DISPLAY or WAYLAND_DISPLAY"
    try:
        import jeepney  # noqa: F401
        from jeepney.bus import find_session_bus
    except ImportError as exc:
        return False, f"jeepney unavailable: {exc}"
    try:
        addr = find_session_bus()
        if not addr:
            return False, "no D-Bus session bus address"
        return True, ""
    except Exception as exc:
        return False, f"D-Bus session bus unavailable: {exc}"


def build_menu_items(
    headline: str,
    restart_actions: tuple[tuple[str, str], ...],
) -> list[tuple[int, dict[str, tuple[str, Any]]]]:
    """Build deterministic com.canonical.dbusmenu child nodes (id, props dict)."""
    items: list[tuple[int, dict[str, tuple[str, Any]]]] = [
        (_ID_STATUS, {"label": ("s", headline[:60]), "enabled": ("b", False)}),
        (_ID_SEP_1, {"type": ("s", "separator")}),
        (_ID_OPEN, {"label": ("s", "打开控制台面板"), "enabled": ("b", True)}),
        (_ID_COPY, {"label": ("s", "复制公网 MCP 地址"), "enabled": ("b", True)}),
        (_ID_SEP_2, {"type": ("s", "separator")}),
    ]
    for idx, (label, _act) in enumerate(restart_actions):
        items.append((_ID_RESTART_BASE + idx, {"label": ("s", label), "enabled": ("b", True)}))
    items.append((_ID_SEP_3, {"type": ("s", "separator")}))
    items.append((_ID_QUIT, {"label": ("s", "退出托盘"), "enabled": ("b", True)}))
    return items


def _conn_socket(conn: Any) -> Any:
    """Return underlying socket across jeepney 0.7.x (`sock`) and 0.8+ (`socket`)."""
    sock = getattr(conn, "sock", None)
    if sock is None:
        sock = getattr(conn, "socket", None)
    if sock is None:
        raise AttributeError("jeepney DBusConnection exposes neither .sock nor .socket")
    return sock


def run_linux_sni_tray(
    controller: Any,
    restart_actions: tuple[tuple[str, str], ...],
    open_dashboard_fn: Callable[[str], bool],
    on_ready: Optional[Callable[[str], None]] = None,
) -> int:
    """Run blocking D-Bus StatusNotifierItem event loop until stopped."""
    from jeepney import DBusAddress, HeaderFields, MessageType, message_bus, new_error, new_method_call, new_method_return, new_signal
    from jeepney.io.blocking import open_dbus_connection

    conn = open_dbus_connection(bus="SESSION")
    wake_r, wake_w = socket.socketpair()
    wake_r.setblocking(False)
    wake_w.setblocking(False)

    bus_name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
    # Request a well-known SNI name (optional on KDE/GNOME, improves compatibility with older watchers)
    try:
        conn.send_and_get_reply(message_bus.RequestName(bus_name), timeout=2.0)
    except Exception:
        bus_name = conn.unique_name

    # Subscribe to StatusNotifierWatcher owner changes so we re-register after shell restarts.
    try:
        match = (
            f"type='signal',interface='org.freedesktop.DBus',"
            f"member='NameOwnerChanged',arg0='{_WATCHER_BUS}'"
        )
        conn.send_and_get_reply(message_bus.AddMatch(match), timeout=2.0)
    except Exception:
        pass

    if on_ready is not None:
        try:
            on_ready(bus_name)
        except Exception:
            pass

    watcher_addr = DBusAddress(_WATCHER_PATH, bus_name=_WATCHER_BUS, interface=_WATCHER_IFACE)
    sni_addr = DBusAddress(_SNI_PATH, interface=_SNI_IFACE)
    menu_addr = DBusAddress(_MENU_PATH, interface=_MENU_IFACE)
    notify_addr = DBusAddress(_NOTIFY_PATH, bus_name=_NOTIFY_BUS, interface=_NOTIFY_IFACE)

    def _register_with_watcher() -> bool:
        try:
            call = new_method_call(watcher_addr, "RegisterStatusNotifierItem", "s", (_SNI_PATH,))
            conn.send(call)
            return True
        except Exception:
            return False

    # Wait briefly at login autostart for the desktop panel's StatusNotifierWatcher to come up.
    registered = _register_with_watcher()
    if not registered:
        for _ in range(10):
            if controller._stop_flag.wait(0.5):
                conn.close()
                wake_r.close()
                wake_w.close()
                return 0
            if _register_with_watcher():
                break

    state = {"overall": "setup", "headline": "AgentDock: 初始化中...", "rev": 1}
    cmds: queue.Queue[tuple[str, Any]] = queue.Queue()

    def _wake() -> None:
        try:
            wake_w.send(b"\x01")
        except OSError:
            pass

    def _sni_props() -> dict[str, tuple[str, Any]]:
        pix = [(32, 32, render_status_argb_be(state["overall"], 32))]
        return {
            "Category": ("s", "ApplicationStatus"),
            "Id": ("s", "agentdock-desktop"),
            "Title": ("s", "AgentDock"),
            "Status": ("s", "Active"),
            "WindowId": ("u", 0),
            "IconName": ("s", ""),
            "IconPixmap": ("a(iiay)", pix),
            "OverlayIconName": ("s", ""),
            "OverlayIconPixmap": ("a(iiay)", []),
            "AttentionIconName": ("s", ""),
            "AttentionIconPixmap": ("a(iiay)", []),
            "ToolTip": ("(sa(iiay)ss)", ("", [], "AgentDock", state["headline"])),
            "ItemIsMenu": ("b", False),
            "Menu": ("o", _MENU_PATH),
        }

    def _menu_props() -> dict[str, tuple[str, Any]]:
        return {
            "Version": ("u", 3),
            "TextDirection": ("s", "ltr"),
            "Status": ("s", "normal"),
            "IconThemePath": ("as", []),
        }

    def _menu_layout(parent_id: int) -> tuple[int, tuple[int, dict[str, tuple[str, Any]], list[tuple[str, Any]]]]:
        if parent_id != 0:
            for mid, props in build_menu_items(state["headline"], restart_actions):
                if mid == parent_id:
                    return state["rev"], (mid, props, [])
            return state["rev"], (parent_id, {}, [])
        children = [
            ("(ia{sv}av)", (mid, props, []))
            for mid, props in build_menu_items(state["headline"], restart_actions)
        ]
        return state["rev"], (0, {"children-display": ("s", "submenu")}, children)

    def _handle_menu_click(item_id: int) -> None:
        if item_id == _ID_OPEN:
            threading.Thread(target=open_dashboard_fn, args=(controller.dashboard_url,), daemon=True).start()
        elif item_id == _ID_COPY:
            def _copy():
                val = controller.on_copy_endpoint("public") or controller.on_copy_endpoint("local")
                if val and set_linux_clipboard(val):
                    controller.notify("AgentDock", "已复制 MCP 接入地址到剪贴板")
                else:
                    controller.notify("AgentDock", "当前暂无可复制的 MCP 地址或未安装 wl-copy/xclip")
            threading.Thread(target=_copy, daemon=True).start()
        elif _ID_RESTART_BASE <= item_id < _ID_RESTART_BASE + len(restart_actions):
            _label, act = restart_actions[item_id - _ID_RESTART_BASE]
            controller._action_slot(act)()
        elif item_id == _ID_QUIT:
            controller._stop_flag.set()
            controller.on_quit()
            _wake()

    def _handle_message(msg: Any) -> None:
        mtype = msg.header.message_type
        fields = msg.header.fields
        if mtype == MessageType.signal:
            if fields.get(HeaderFields.member) == "NameOwnerChanged":
                body = msg.body
                if len(body) >= 3 and body[0] == _WATCHER_BUS and body[2]:
                    _register_with_watcher()
            return
        if mtype != MessageType.method_call:
            return
        path = fields.get(HeaderFields.path, "")
        iface = fields.get(HeaderFields.interface, "")
        member = fields.get(HeaderFields.member, "")

        try:
            if member == "Introspect" and iface in (_INTROSPECT_IFACE, ""):
                xml = _MENU_INTROSPECT_XML if path == _MENU_PATH else _SNI_INTROSPECT_XML
                conn.send(new_method_return(msg, "s", (xml,)))
                return

            if iface == _PROPS_IFACE:
                target_iface = msg.body[0] if msg.body else ""
                props = _menu_props() if (path == _MENU_PATH or target_iface == _MENU_IFACE) else _sni_props()
                if member == "Get":
                    prop_name = msg.body[1]
                    if prop_name in props:
                        conn.send(new_method_return(msg, "v", (props[prop_name],)))
                    else:
                        conn.send(new_error(msg, "org.freedesktop.DBus.Error.InvalidArgs", "s", (f"Unknown property {prop_name}",)))
                    return
                if member == "GetAll":
                    conn.send(new_method_return(msg, "a{sv}", (props,)))
                    return

            if path == _SNI_PATH and iface in (_SNI_IFACE, ""):
                if member in ("Activate", "SecondaryActivate"):
                    threading.Thread(target=open_dashboard_fn, args=(controller.dashboard_url,), daemon=True).start()
                    conn.send(new_method_return(msg))
                    return
                if member in ("ContextMenu", "Scroll"):
                    conn.send(new_method_return(msg))
                    return

            if path == _MENU_PATH and iface in (_MENU_IFACE, ""):
                if member == "GetLayout":
                    parent_id = int(msg.body[0]) if msg.body else 0
                    rev, layout = _menu_layout(parent_id)
                    conn.send(new_method_return(msg, "u(ia{sv}av)", (rev, layout)))
                    return
                if member == "GetGroupProperties":
                    wanted = set(int(x) for x in (msg.body[0] if msg.body else ()))
                    rows = [
                        (mid, props)
                        for mid, props in build_menu_items(state["headline"], restart_actions)
                        if not wanted or mid in wanted
                    ]
                    conn.send(new_method_return(msg, "a(ia{sv})", (rows,)))
                    return
                if member == "GetProperty":
                    mid = int(msg.body[0])
                    pname = str(msg.body[1])
                    for item_id, props in build_menu_items(state["headline"], restart_actions):
                        if item_id == mid and pname in props:
                            conn.send(new_method_return(msg, "v", (props[pname],)))
                            return
                    conn.send(new_error(msg, "org.freedesktop.DBus.Error.InvalidArgs", "s", ("Not found",)))
                    return
                if member == "AboutToShow":
                    conn.send(new_method_return(msg, "b", (False,)))
                    return
                if member == "Event":
                    item_id = int(msg.body[0])
                    event_id = str(msg.body[1])
                    if event_id == "clicked":
                        _handle_menu_click(item_id)
                    conn.send(new_method_return(msg))
                    return

            conn.send(new_error(msg, "org.freedesktop.DBus.Error.UnknownMethod", "s", (f"Unknown {iface}.{member}",)))
        except Exception:
            pass

    def _notify(title: str, body: str) -> None:
        cmds.put(("notify", (title, body)))
        _wake()

    def _quit() -> None:
        cmds.put(("quit", None))
        _wake()

    controller._notify_fn = _notify
    controller._quit_fn = _quit

    def _poller() -> None:
        while not controller._stop_flag.is_set():
            try:
                snap = controller.get_status()
                cmds.put(("status", (snap.get("overall", "setup"), snap.get("headline", "") or "AgentDock")))
                _wake()
            except Exception:
                pass
            controller._stop_flag.wait(10.0)

    threading.Thread(target=_poller, daemon=True).start()

    backend_failed = False
    try:
        dbus_sock = _conn_socket(conn)
        while not controller._stop_flag.is_set():
            try:
                readable, _, _ = select.select([dbus_sock, wake_r], [], [], 1.0)
            except (OSError, ValueError):
                backend_failed = True
                break
            if wake_r in readable:
                try:
                    wake_r.recv(4096)
                except OSError:
                    pass
                while True:
                    try:
                        kind, payload = cmds.get_nowait()
                    except queue.Empty:
                        break
                    if kind == "quit":
                        controller._stop_flag.set()
                        break
                    if kind == "status":
                        overall, headline = payload
                        icon_changed = overall != state["overall"]
                        tip_changed = headline != state["headline"]
                        state["overall"] = overall
                        state["headline"] = headline
                        if icon_changed:
                            conn.send(new_signal(sni_addr, "NewIcon"))
                        if tip_changed:
                            state["rev"] += 1
                            conn.send(new_signal(sni_addr, "NewToolTip"))
                            conn.send(new_signal(menu_addr, "LayoutUpdated", "ui", (state["rev"], 0)))
                    elif kind == "notify":
                        title, body = payload
                        try:
                            call = new_method_call(
                                notify_addr,
                                "Notify",
                                "susssasa{sv}i",
                                ("AgentDock", 0, "", title, body, [], {}, 5000),
                            )
                            conn.send(call)
                        except Exception:
                            pass
            if dbus_sock in readable:
                while not controller._stop_flag.is_set():
                    try:
                        msg = conn.receive(timeout=0.0)
                    except TimeoutError:
                        break
                    except Exception:
                        # Runtime D-Bus disconnect: do NOT mark user quit; return non-zero so app.py degrades to Web UI.
                        backend_failed = True
                        break
                    _handle_message(msg)
                    # Drain any additional complete messages already buffered in socket/parser.
                    try:
                        r2, _, _ = select.select([dbus_sock], [], [], 0.0)
                    except (OSError, ValueError):
                        backend_failed = True
                        break
                    if not r2 and not getattr(conn.parser, "buf", b""):
                        break
                if backend_failed:
                    break
    finally:
        try:
            conn.close()
        except Exception:
            pass
        for sock in (wake_r, wake_w):
            try:
                sock.close()
            except OSError:
                pass
    return 1 if (backend_failed and not controller._stop_flag.is_set()) else 0


def probe_linux_sni_tray(restart_actions: tuple[tuple[str, str], ...]) -> tuple[bool, str]:
    """Start a real SNI tray loop on the live D-Bus session bus, query properties/menu/click, and quit."""
    from jeepney import DBusAddress, new_method_call
    from jeepney.io.blocking import open_dbus_connection

    ready_ev = threading.Event()
    bus_holder: list[str] = []
    err_holder: list[Exception] = []
    clicked_actions: list[str] = []
    quit_called = threading.Event()

    class _ProbeController:
        dashboard_url = "http://127.0.0.1:18322/"
        _stop_flag = threading.Event()
        _notify_fn = None
        _quit_fn = None

        def get_status(self):
            return {"overall": "green", "headline": "Probe Healthy"}

        def on_copy_endpoint(self, _which: str) -> str:
            return ""

        def notify(self, _t: str, _m: str) -> None:
            return

        def on_quit(self) -> None:
            quit_called.set()

        def _action_slot(self, action: str):
            def _slot(*_a):
                clicked_actions.append(action)
            return _slot

    ctl = _ProbeController()
    rc_holder: list[int] = []

    def _run():
        try:
            rc = run_linux_sni_tray(
                ctl,
                restart_actions,
                lambda _u: True,
                on_ready=lambda name: (bus_holder.append(name), ready_ev.set()),
            )
            rc_holder.append(rc)
        except Exception as exc:
            err_holder.append(exc)
            ready_ev.set()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    if not ready_ev.wait(timeout=5.0):
        ctl._stop_flag.set()
        return False, "SNI tray timed out waiting for D-Bus readiness"
    if err_holder:
        return False, f"SNI tray startup failed: {type(err_holder[0]).__name__}: {err_holder[0]}"
    bus_name = bus_holder[0]

    client = open_dbus_connection(bus="SESSION")
    try:
        props_addr = DBusAddress(_SNI_PATH, bus_name=bus_name, interface=_PROPS_IFACE)
        rep = client.send_and_get_reply(new_method_call(props_addr, "GetAll", "s", (_SNI_IFACE,)), timeout=3.0)
        props = rep.body[0]
        if props.get("Id") != ("s", "agentdock-desktop"):
            return False, f"unexpected SNI Id: {props.get('Id')!r}"
        menu_addr = DBusAddress(_MENU_PATH, bus_name=bus_name, interface=_MENU_IFACE)
        mrep = client.send_and_get_reply(new_method_call(menu_addr, "GetLayout", "iias", (0, -1, [])), timeout=3.0)
        _rev, root_node = mrep.body
        if len(root_node[2]) != len(build_menu_items("Probe", restart_actions)):
            return False, f"unexpected menu item count: {len(root_node[2])}"
        # Trigger first restart action click, then Quit click
        client.send_and_get_reply(
            new_method_call(menu_addr, "Event", "isvu", (_ID_RESTART_BASE, "clicked", ("s", ""), 0)),
            timeout=3.0,
        )
        client.send_and_get_reply(
            new_method_call(menu_addr, "Event", "isvu", (_ID_QUIT, "clicked", ("s", ""), 0)),
            timeout=3.0,
        )
    except Exception as exc:
        ctl._stop_flag.set()
        return False, f"SNI D-Bus probe RPC failed: {type(exc).__name__}: {exc}"
    finally:
        client.close()

    t.join(timeout=5.0)
    if t.is_alive():
        ctl._stop_flag.set()
        return False, "SNI tray thread did not exit after Quit menu click"
    if err_holder:
        return False, f"SNI tray loop crashed: {type(err_holder[0]).__name__}: {err_holder[0]}"
    if not quit_called.is_set() or not clicked_actions:
        return False, f"SNI menu callbacks missing (actions={clicked_actions}, quit={quit_called.is_set()})"
    if rc_holder != [0]:
        return False, f"SNI tray exited with {rc_holder}"
    return True, f"sni verified over D-Bus ({bus_name})"
