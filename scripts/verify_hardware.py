"""Run the opt-in live Bluetooth adapter smoke test."""

from __future__ import annotations

import argparse
import asyncio
import multiprocessing
from pathlib import Path
import sys


ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from red_team.real_ble_auditor import (  # noqa: E402
    BluetoothUnavailableError,
    scan_real_ble_devices,
)


def scan_worker(duration: float, result_queue: multiprocessing.Queue) -> None:
    try:
        devices = asyncio.run(
            scan_real_ble_devices(duration_s=max(1.0, min(duration, 15.0)))
        )
    except BluetoothUnavailableError as exc:
        result_queue.put(("skipped", str(exc)))
    except Exception as exc:  # pragma: no cover - depends on host adapter/OS
        result_queue.put(("failed", f"{type(exc).__name__}: {exc}"))
    else:
        result_queue.put(("pass", devices))


def run_scan(duration: float) -> int:
    result_queue: multiprocessing.Queue = multiprocessing.Queue()
    process = multiprocessing.get_context("spawn").Process(
        target=scan_worker,
        args=(duration, result_queue),
    )
    process.start()
    process.join(timeout=max(15.0, min(duration, 15.0) + 10.0))

    if process.is_alive():
        process.terminate()
        process.join(timeout=3.0)
        print("HARDWARE_SMOKE_FAILED: Bluetooth scan exceeded hard timeout")
        return 1

    if result_queue.empty():
        print(f"HARDWARE_SMOKE_FAILED: scan worker exited with code {process.exitcode}")
        return 1

    status, payload = result_queue.get()
    if status == "skipped":
        print(f"HARDWARE_SMOKE_SKIPPED: {payload}")
        return 2
    if status == "failed":
        print(f"HARDWARE_SMOKE_FAILED: {payload}")
        return 1

    devices = payload

    print("HARDWARE_SMOKE_PASS:")
    print(f"  devices_seen = {len(devices)}")
    for device in devices[:5]:
        print(
            f"  - {device.get('address', '-')} | {device.get('name', '<Unnamed>')} "
            f"| RSSI={device.get('rssi', '?')}"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="BTLE live adapter smoke test")
    parser.add_argument("--duration", type=float, default=4.0)
    args = parser.parse_args()
    return run_scan(args.duration)


if __name__ == "__main__":
    raise SystemExit(main())
