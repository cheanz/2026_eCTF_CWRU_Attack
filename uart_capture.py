"""
uart_capture.py — Passive UART capture with relative timestamps.

Monitors one or two COM ports (TX and RX lines separately) and logs every byte
with a timestamp relative to the FIRST byte seen in the session (t0 = 0.000 s).

Modes:
  Single-port  (--rx only)     — captures bytes arriving on one port (RX line tap)
  Dual-port    (--rx + --tx)   — captures both directions independently

Output:
  <out>.csv    — human-readable:  elapsed_ms, direction, hex_bytes, ascii_preview
  <out>.bin    — raw binary:      each record = [4B elapsed_ms LE][1B dir][1B len][Nb data]

Usage:
  # Monitor one line (e.g. RX tap via USB-UART adapter)
  python uart_capture.py --rx COM3 --baud 115200 --out capture

  # Monitor both lines with separate adapters
  python uart_capture.py --rx COM3 --tx COM4 --baud 115200 --out capture

  # Chunk by idle gap (group bytes that arrive within --gap ms of each other)
  python uart_capture.py --rx COM3 --tx COM4 --gap 5 --out capture
"""

import argparse
import csv
import struct
import sys
import threading
import time

try:
    import serial
except ImportError:
    print("pip install pyserial")
    sys.exit(1)


# --------------------------------------------------------------------------- #
# Globals shared between threads
# --------------------------------------------------------------------------- #
_t0: float | None = None
_t0_lock = threading.Lock()
_csv_writer = None
_csv_lock = threading.Lock()
_bin_file = None
_stop = threading.Event()


def get_elapsed_ms() -> float:
    """Return milliseconds since t0 (set on first byte)."""
    return (time.perf_counter() - _t0) * 1000.0


def record(direction: str, data: bytes, elapsed_ms: float):
    """Write one record to CSV and binary outputs."""
    ascii_preview = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in data)
    hex_str = data.hex()

    with _csv_lock:
        _csv_writer.writerow({
            "elapsed_ms": f"{elapsed_ms:.3f}",
            "direction":  direction,
            "hex":        hex_str,
            "ascii":      ascii_preview,
            "length":     len(data),
        })

    # Binary record: [4B elapsed_ms as uint32][1B dir: 0=RX,1=TX][1B len][Nb data]
    dir_byte = 0 if direction == "RX" else 1
    length = min(len(data), 255)
    _bin_file.write(struct.pack("<IBB", int(elapsed_ms), dir_byte, length))
    _bin_file.write(data[:length])
    _bin_file.flush()


def capture_thread(port: serial.Serial, direction: str, gap_s: float):
    """Read bytes from port, group by idle gap, record with timestamps."""
    global _t0

    buf = bytearray()
    last_byte_time = None

    while not _stop.is_set():
        try:
            waiting = port.in_waiting
            if waiting:
                chunk = port.read(waiting)
            else:
                chunk = port.read(1)   # blocking with timeout
        except serial.SerialException as e:
            print(f"[{direction}] Serial error: {e}")
            _stop.set()
            break

        if not chunk:
            # Idle — flush any pending buffer
            if buf and last_byte_time is not None:
                if time.perf_counter() - last_byte_time >= gap_s:
                    record(direction, bytes(buf), get_elapsed_ms())
                    buf.clear()
                    last_byte_time = None
            continue

        now = time.perf_counter()

        # Set t0 on very first byte across all threads
        with _t0_lock:
            if _t0 is None:
                _t0 = now
                print(f"[t0 set] First byte on {direction} at system clock {time.strftime('%H:%M:%S')}")

        elapsed = get_elapsed_ms()

        # Flush previous chunk if gap exceeded
        if buf and last_byte_time is not None and (now - last_byte_time) >= gap_s:
            record(direction, bytes(buf), elapsed)
            buf.clear()

        buf.extend(chunk)
        last_byte_time = now

        # Print to console
        preview = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        print(f"[{elapsed:10.3f} ms] [{direction}] {len(chunk):3d}B  {chunk.hex()}  {preview}")

    # Flush remainder
    if buf:
        record(direction, bytes(buf), get_elapsed_ms() if _t0 else 0.0)


def main():
    global _t0, _csv_writer, _bin_file

    ap = argparse.ArgumentParser(description="Passive UART capture with relative timestamps")
    ap.add_argument("--rx",   metavar="PORT", help="COM port for RX line (required)")
    ap.add_argument("--tx",   metavar="PORT", help="COM port for TX line (optional second adapter)")
    ap.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    ap.add_argument("--gap",  type=float, default=2.0,
                    help="Idle gap in ms to split records (default: 2 ms)")
    ap.add_argument("--out",  default="uart_capture", help="Output base name (default: uart_capture)")
    args = ap.parse_args()

    if not args.rx:
        ap.print_help()
        sys.exit(1)

    gap_s = args.gap / 1000.0

    csv_path = args.out + ".csv"
    bin_path = args.out + ".bin"

    csv_fh = open(csv_path, "w", newline="")
    _csv_writer = csv.DictWriter(csv_fh, fieldnames=["elapsed_ms", "direction", "hex", "ascii", "length"])
    _csv_writer.writeheader()

    _bin_file = open(bin_path, "wb")

    ports = []
    try:
        rx_port = serial.Serial(args.rx, args.baud, timeout=0.05)
        ports.append(rx_port)
        print(f"Opened RX port: {args.rx} @ {args.baud}")

        tx_port = None
        if args.tx:
            tx_port = serial.Serial(args.tx, args.baud, timeout=0.05)
            ports.append(tx_port)
            print(f"Opened TX port: {args.tx} @ {args.baud}")
    except serial.SerialException as e:
        print(f"Failed to open port: {e}")
        sys.exit(1)

    threads = [threading.Thread(target=capture_thread, args=(rx_port, "RX", gap_s), daemon=True)]
    if tx_port:
        threads.append(threading.Thread(target=capture_thread, args=(tx_port, "TX", gap_s), daemon=True))

    print(f"Waiting for first byte... (Ctrl-C to stop)  Output: {csv_path}, {bin_path}")
    for t in threads:
        t.start()

    try:
        while not _stop.is_set():
            time.sleep(0.1)
    except KeyboardInterrupt:
        print("\nStopping capture.")
        _stop.set()

    for t in threads:
        t.join(timeout=2)

    csv_fh.close()
    _bin_file.close()
    for p in ports:
        p.close()

    print(f"Done. Records saved to {csv_path} and {bin_path}")


if __name__ == "__main__":
    main()
