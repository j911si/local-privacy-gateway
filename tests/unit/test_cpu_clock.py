from __future__ import annotations

import time

from cpu_clock import cpu_seconds


def _busy(seconds: float) -> None:
    end = time.process_time() + seconds
    while time.process_time() < end:
        pass


def test_agrees_with_the_clock_of_the_system() -> None:
    _busy(0.02)  # up to a step of the coarse Windows clock
    coarse, fine = time.process_time(), cpu_seconds()
    _busy(1)
    coarse, fine = time.process_time() - coarse, cpu_seconds() - fine
    assert 0.99 < fine / coarse < 1.25  # never shorter, see cpu_clock.py


def test_sees_work_far_below_a_step_of_the_windows_clock() -> None:
    readings = []
    for _ in range(50):
        started = cpu_seconds()
        sum(range(20_000))
        readings.append(cpu_seconds() - started)
    assert all(0 < reading < 0.1 for reading in readings)
