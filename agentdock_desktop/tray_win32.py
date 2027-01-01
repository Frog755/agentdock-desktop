"""Pure-stdlib ctypes native Windows system tray (Shell_NotifyIconW, zero Qt/Pillow deps)."""

from __future__ import annotations

import ctypes
import sys
import threading
from typing import Any, Callable, Optional

from .tray_icons import render_status_bgra_premul

_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_COMMAND = 0x0111
_WM_CONTEXTMENU = 0x007B
_WM_LBUTTONUP = 0x0202
_WM_LBUTTONDBLCLK = 0x0203
_WM_RBUTTONUP = 0x0205
_WM_APP = 0x8000
_WM_TRAYICON = _WM_APP + 1
_WM_UPDATE_STATUS = _WM_APP + 2
_WM_SHOW_BALLOON = _WM_APP + 3

_NIM_ADD = 0x00000000
_NIM_MODIFY = 0x00000001
_NIM_DELETE = 0x00000002
_NIF_MESSAGE = 0x00000001
_NIF_ICON = 0x00000002
_NIF_TIP = 0x00000004
_NIF_INFO = 0x00000010
_NIIF_INFO = 0x00000001

_MF_STRING = 0x00000000
_MF_GRAYED = 0x00000001
_MF_DISABLED = 0x00000002
_MF_SEPARATOR = 0x00000800
_TPM_LEFTALIGN = 0x0000
_TPM_BOTTOMALIGN = 0x0020
_TPM_RIGHTBUTTON = 0x0002

_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002

_CMD_OPEN = 1001
_CMD_COPY = 1002
_CMD_RESTART_BASE = 1010
_CMD_QUIT = 1099


def set_windows_clipboard(text: str) -> bool:
    """Copy Unicode *text* into the Windows clipboard using Win32 APIs."""
    if sys.platform != "win32" or not text:
        return False
    try:
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
        user32.SetClipboardData.restype = ctypes.c_void_p

        encoded = (text + "\0").encode("utf-16-le")
        if not user32.OpenClipboard(None):
            return False
        hmem = None
        try:
            user32.EmptyClipboard()
            hmem = kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(encoded))
            if not hmem:
                return False
            ptr = kernel32.GlobalLock(hmem)
            if not ptr:
                kernel32.GlobalFree(hmem)
                return False
            try:
                ctypes.memmove(ptr, encoded, len(encoded))
            finally:
                kernel32.GlobalUnlock(hmem)
            if not user32.SetClipboardData(_CF_UNICODETEXT, hmem):
                kernel32.GlobalFree(hmem)
                return False
            hmem = None  # ownership transferred to Windows clipboard
            return True
        finally:
            user32.CloseClipboard()
    except Exception:
        return False


def _create_hicon_from_state(state_key: str, size: int = 32) -> int:
    """Create a Win32 HICON from premultiplied BGRA bytes via CreateDIBSection + CreateIconIndirect."""
    from ctypes import wintypes

    class _BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class _ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", wintypes.HBITMAP),
            ("hbmColor", wintypes.HBITMAP),
        ]

    gdi32 = ctypes.windll.gdi32
    user32 = ctypes.windll.user32
    gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC, ctypes.c_void_p, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
    ]
    gdi32.CreateDIBSection.restype = wintypes.HBITMAP
    gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
    gdi32.CreateBitmap.restype = wintypes.HBITMAP
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    user32.CreateIconIndirect.argtypes = [ctypes.POINTER(_ICONINFO)]
    user32.CreateIconIndirect.restype = wintypes.HICON

    bmi = _BITMAPINFOHEADER()
    bmi.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
    bmi.biWidth = size
    bmi.biHeight = -size  # top-down DIB
    bmi.biPlanes = 1
    bmi.biBitCount = 32
    bmi.biCompression = 0  # BI_RGB

    bits_ptr = ctypes.c_void_p()
    hbm_color = gdi32.CreateDIBSection(None, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
    if not hbm_color:
        return 0
    bgra = render_status_bgra_premul(state_key, size)
    ctypes.memmove(bits_ptr, bgra, len(bgra))
    hbm_mask = gdi32.CreateBitmap(size, size, 1, 1, None)
    try:
        ii = _ICONINFO(fIcon=True, xHotspot=0, yHotspot=0, hbmMask=hbm_mask, hbmColor=hbm_color)
        return int(user32.CreateIconIndirect(ctypes.byref(ii)) or 0)
    finally:
        gdi32.DeleteObject(hbm_color)
        if hbm_mask:
            gdi32.DeleteObject(hbm_mask)


def _configure_win32_apis(user32: Any, kernel32: Any, shell32: Any, nid_cls: Any) -> None:
    """Declare explicit 64-bit-safe argtypes/restype on all Win32 ctypes functions."""
    from ctypes import wintypes

    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.RegisterClassExW.argtypes = [ctypes.c_void_p]
    user32.RegisterClassExW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.TrackPopupMenuEx.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
    ]
    user32.TrackPopupMenuEx.restype = wintypes.BOOL
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.GetCursorPos.argtypes = [ctypes.c_void_p]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.GetMessageW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.c_void_p]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.c_void_p]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(nid_cls)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL


def run_win32_tray(
    controller: Any,
    restart_actions: tuple[tuple[str, str], ...],
    open_dashboard_fn: Callable[[str], bool],
) -> int:
    """Run blocking Win32 native system tray event loop until stopped."""
    if sys.platform != "win32":
        return 1
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    shell32 = ctypes.windll.shell32

    WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class _WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HICON),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    class _NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
        ]

    class _POINT(ctypes.Structure):
        _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]

    class _MSG(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("message", wintypes.UINT),
            ("wParam", wintypes.WPARAM),
            ("lParam", wintypes.LPARAM),
            ("time", wintypes.DWORD),
            ("pt", _POINT),
        ]

    _configure_win32_apis(user32, kernel32, shell32, _NOTIFYICONDATAW)

    state_lock = threading.Lock()
    cur_state = {"overall": "setup", "headline": "AgentDock: 初始化中..."}
    pending_balloon: list[tuple[str, str]] = []
    icon_cache: dict[str, int] = {}
    hwnd_box: list[int] = [0]
    wm_taskbar = user32.RegisterWindowMessageW("TaskbarCreated")

    def _get_icon(state_key: str) -> int:
        if state_key not in icon_cache:
            icon_cache[state_key] = _create_hicon_from_state(state_key, 32)
        return icon_cache[state_key]

    def _make_nid(hwnd: int, flags: int, tip: str = "", title: str = "", msg: str = "", state_key: str = "setup") -> _NOTIFYICONDATAW:
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = _WM_TRAYICON
        nid.hIcon = _get_icon(state_key)
        nid.szTip = tip[:127]
        nid.szInfoTitle = title[:63]
        nid.szInfo = msg[:255]
        nid.dwInfoFlags = _NIIF_INFO
        return nid

    def _show_menu(hwnd: int) -> None:
        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            with state_lock:
                headline = cur_state["headline"][:60]
            user32.AppendMenuW(hmenu, _MF_STRING | _MF_GRAYED | _MF_DISABLED, 0, headline)
            user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, _MF_STRING, _CMD_OPEN, "打开控制台面板")
            user32.AppendMenuW(hmenu, _MF_STRING, _CMD_COPY, "复制公网 MCP 地址")
            user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
            for i, (label, _act) in enumerate(restart_actions):
                user32.AppendMenuW(hmenu, _MF_STRING, _CMD_RESTART_BASE + i, label)
            user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, _MF_STRING, _CMD_QUIT, "退出托盘")
            pt = _POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(hwnd)
            user32.TrackPopupMenuEx(hmenu, _TPM_LEFTALIGN | _TPM_BOTTOMALIGN | _TPM_RIGHTBUTTON, pt.x, pt.y, hwnd, None)
            user32.PostMessageW(hwnd, 0, 0, 0)
        finally:
            user32.DestroyMenu(hmenu)

    def _wndproc(hwnd, msg, wparam, lparam):
        if msg == _WM_TRAYICON:
            ev = lparam & 0xFFFF
            if ev in (_WM_LBUTTONUP, _WM_LBUTTONDBLCLK):
                threading.Thread(target=open_dashboard_fn, args=(controller.dashboard_url,), daemon=True).start()
            elif ev in (_WM_RBUTTONUP, _WM_CONTEXTMENU):
                _show_menu(hwnd)
            return 0
        if msg == _WM_COMMAND:
            cmd = wparam & 0xFFFF
            if cmd == _CMD_OPEN:
                threading.Thread(target=open_dashboard_fn, args=(controller.dashboard_url,), daemon=True).start()
            elif cmd == _CMD_COPY:
                def _do_copy():
                    val = controller.on_copy_endpoint("public") or controller.on_copy_endpoint("local")
                    if val and set_windows_clipboard(val):
                        controller.notify("AgentDock", "已复制 MCP 接入地址到剪贴板")
                    else:
                        controller.notify("AgentDock", "当前暂无可复制的 MCP 地址")
                threading.Thread(target=_do_copy, daemon=True).start()
            elif _CMD_RESTART_BASE <= cmd < _CMD_RESTART_BASE + len(restart_actions):
                _label, act = restart_actions[cmd - _CMD_RESTART_BASE]
                controller._action_slot(act)()
            elif cmd == _CMD_QUIT:
                controller._stop_flag.set()
                controller.on_quit()
                user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            return 0
        if msg == _WM_UPDATE_STATUS:
            with state_lock:
                st, hl = cur_state["overall"], cur_state["headline"]
            nid = _make_nid(hwnd, _NIF_ICON | _NIF_TIP, tip=f"AgentDock — {hl}", state_key=st)
            shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))
            return 0
        if msg == _WM_SHOW_BALLOON:
            with state_lock:
                batch = list(pending_balloon)
                pending_balloon.clear()
                st, hl = cur_state["overall"], cur_state["headline"]
            for title, body in batch[-1:]:
                nid = _make_nid(
                    hwnd, _NIF_INFO | _NIF_TIP | _NIF_ICON,
                    tip=f"AgentDock — {hl}", title=title, msg=body, state_key=st,
                )
                shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))
            return 0
        if wm_taskbar and msg == wm_taskbar:
            with state_lock:
                st, hl = cur_state["overall"], cur_state["headline"]
            nid = _make_nid(hwnd, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP, tip=f"AgentDock — {hl}", state_key=st)
            shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid))
            return 0
        if msg == _WM_CLOSE:
            nid = _make_nid(hwnd, 0)
            shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
            user32.DestroyWindow(hwnd)
            return 0
        if msg == _WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    wndproc_cb = WNDPROC(_wndproc)
    hinst = kernel32.GetModuleHandleW(None)
    cls_name = f"AgentDockTrayWnd_{id(controller)}"
    wc = _WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
    wc.lpfnWndProc = wndproc_cb
    wc.hInstance = hinst
    wc.lpszClassName = cls_name
    user32.RegisterClassExW(ctypes.byref(wc))

    hwnd = user32.CreateWindowExW(0, cls_name, "AgentDockTray", 0, 0, 0, 0, 0, None, None, hinst, None)
    if not hwnd:
        return 1
    hwnd_box[0] = hwnd

    nid = _make_nid(hwnd, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP, tip="AgentDock — 初始化中...", state_key="setup")
    if not shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)):
        user32.DestroyWindow(hwnd)
        hwnd_box[0] = 0
        for hicon in icon_cache.values():
            if hicon:
                user32.DestroyIcon(hicon)
        user32.UnregisterClassW(cls_name, hinst)
        return 1

    def _notify(title: str, body: str) -> None:
        with state_lock:
            pending_balloon.append((title, body))
        if hwnd_box[0]:
            user32.PostMessageW(hwnd_box[0], _WM_SHOW_BALLOON, 0, 0)

    def _quit() -> None:
        if hwnd_box[0]:
            user32.PostMessageW(hwnd_box[0], _WM_CLOSE, 0, 0)

    controller._notify_fn = _notify
    controller._quit_fn = _quit

    def _poller() -> None:
        while not controller._stop_flag.is_set():
            try:
                snap = controller.get_status()
                with state_lock:
                    cur_state["overall"] = snap.get("overall", "setup")
                    cur_state["headline"] = snap.get("headline", "") or "AgentDock"
                if hwnd_box[0]:
                    user32.PostMessageW(hwnd_box[0], _WM_UPDATE_STATUS, 0, 0)
            except Exception:
                pass
            controller._stop_flag.wait(10.0)

    threading.Thread(target=_poller, daemon=True).start()

    msg = _MSG()
    try:
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    finally:
        hwnd_box[0] = 0
        for hicon in icon_cache.values():
            if hicon:
                user32.DestroyIcon(hicon)
        user32.UnregisterClassW(cls_name, hinst)
    return 0


def probe_win32_tray() -> tuple[bool, str]:
    """Create a real hidden Win32 tray window + HICON, verify add/delete lifecycle, and clean up."""
    if sys.platform != "win32":
        return False, "not Windows"
    try:
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        shell32 = ctypes.windll.shell32

        WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class _WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HICON),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        class _NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD),
                ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256),
                ("uTimeoutOrVersion", wintypes.UINT),
                ("szInfoTitle", wintypes.WCHAR * 64),
                ("dwInfoFlags", wintypes.DWORD),
            ]

        _configure_win32_apis(user32, kernel32, shell32, _NOTIFYICONDATAW)

        cb = WNDPROC(lambda h, m, w, l: user32.DefWindowProcW(h, m, w, l))
        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"AgentDockTrayProbe_{id(cb)}"
        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.lpfnWndProc = cb
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        if not user32.RegisterClassExW(ctypes.byref(wc)):
            return False, "RegisterClassExW failed"
        hwnd = user32.CreateWindowExW(0, cls_name, "AgentDockTrayProbe", 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            user32.UnregisterClassW(cls_name, hinst)
            return False, "CreateWindowExW failed"
        hicon = _create_hicon_from_state("green", 32)
        if not hicon:
            user32.DestroyWindow(hwnd)
            user32.UnregisterClassW(cls_name, hinst)
            return False, "CreateIconIndirect failed"
        try:
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
            nid.uCallbackMessage = _WM_TRAYICON
            nid.hIcon = hicon
            nid.szTip = "AgentDock Probe"
            added = bool(shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)))
            if added:
                shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
            # Headless Windows CI runners without an interactive Explorer shell can return False
            # from Shell_NotifyIconW(NIM_ADD); explicitly distinguish full vs partial probe level.
            return (
                True,
                "win32 window+icon+tray verified [level=full]"
                if added
                else "win32 window+icon verified (no explorer shell) [level=partial]",
            )
        finally:
            user32.DestroyIcon(hicon)
            user32.DestroyWindow(hwnd)
            user32.UnregisterClassW(cls_name, hinst)
    except Exception as exc:
        return False, f"win32 tray probe failed: {type(exc).__name__}: {exc}"
