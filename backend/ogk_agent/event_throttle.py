"""Giới hạn số sự kiện "chặn web" gửi lên server (lỗi U).

Thấy trên máy thật: một chương trình chạy nền hỏi đi hỏi lại một tên miền bị
chặn, mỗi lần bị chặn lại sinh một sự kiện -> khoảng 100 sự kiện/phút, đúng
bằng số sự kiện agent gửi được mỗi lần heartbeat. Hàng đợi vì thế không bao giờ
hết, các sự kiện quan trọng (đã dùng thêm 1 phút, hết giờ...) tới server trễ
hàng giờ. Mỗi tên miền chỉ ghi 1 sự kiện chặn trong mỗi khoảng `window_sec`.
"""
from __future__ import annotations

import threading
import time
from typing import Callable


class BlockedEventThrottle:
    def __init__(
        self,
        window_sec: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 2000,
    ) -> None:
        self.window_sec = float(window_sec)
        self._clock = clock
        self._max_keys = max_keys
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def should_record(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self.window_sec:
                return False
            if len(self._last) >= self._max_keys:
                cutoff = now - self.window_sec
                self._last = {k: v for k, v in self._last.items() if v >= cutoff}
            self._last[key] = now
            return True
