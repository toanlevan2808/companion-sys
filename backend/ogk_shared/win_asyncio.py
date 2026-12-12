from __future__ import annotations

import asyncio
import sys
from typing import Any


def enable_windows_vt_console() -> None:
    """Enables ANSI VT100 escape processing on Windows Console handles to avoid raw '←[32m' sequences."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        for std_handle in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(std_handle)
            if handle in (0, -1):
                continue
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(
                    handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                )
    except Exception:
        pass


def disable_windows_console_quick_edit() -> bool:
    """Tắt chế độ QuickEdit của cửa sổ console trên Windows.

    Khi QuickEdit bật, chỉ cần click chuột vào cửa sổ là Windows chuyển sang chế độ
    "Select" và TẠM DỪNG mọi lần ghi ra màn hình — agent bị treo theo (DNS proxy
    không trả lời, máy trẻ mất mạng). Phát hiện khi kiểm thử thật trên Windows.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ENABLE_QUICK_EDIT_MODE = 0x0040
        ENABLE_EXTENDED_FLAGS = 0x0080
        handle = kernel32.GetStdHandle(-10)  # STD_INPUT_HANDLE
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        new_mode = (mode.value | ENABLE_EXTENDED_FLAGS) & ~ENABLE_QUICK_EDIT_MODE
        return bool(kernel32.SetConsoleMode(handle, new_mode))
    except Exception:
        return False


def install_windows_proactor_exception_filter(
    loop: asyncio.AbstractEventLoop | None = None,
) -> None:
    """
    Suppresses harmless WinError 10054/10053/995 ConnectionResetError tracebacks
    from asyncio's _ProactorBasePipeTransport._call_connection_lost on Python 3.10 Windows
    when a browser/TLS client abruptly closes a connection.
    """
    if sys.platform != "win32":
        return

    try:
        target_loop = loop or asyncio.get_running_loop()
    except RuntimeError:
        return

    if getattr(target_loop, "_ogk_proactor_filter_installed", False):
        return

    previous_handler = target_loop.get_exception_handler()

    def _filtered_handler(
        ev_loop: asyncio.AbstractEventLoop, context: dict[str, Any]
    ) -> None:
        exc = context.get("exception")
        message = str(context.get("message") or "")
        winerr = getattr(exc, "winerror", None)
        if isinstance(exc, ConnectionResetError) or (
            isinstance(exc, OSError) and winerr in (10053, 10054, 995)
        ):
            if (
                "_call_connection_lost" in message
                or "_ProactorBasePipeTransport" in repr(context.get("handle"))
                or isinstance(exc, ConnectionResetError)
            ):
                return

        if previous_handler is not None:
            previous_handler(ev_loop, context)
        else:
            ev_loop.default_exception_handler(context)

    target_loop.set_exception_handler(_filtered_handler)
    setattr(target_loop, "_ogk_proactor_filter_installed", True)
