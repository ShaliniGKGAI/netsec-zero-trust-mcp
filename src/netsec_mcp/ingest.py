"""Bounded local extraction. Raw attachments never enter the audit log."""

import csv
import io
import json
from itertools import islice
from pathlib import Path

import dpkt
from PIL import Image

from .normalizer import normalize

IMAGES = {"png", "jpg", "jpeg"}
CAPTURES = {"pcap", "pcapng"}
TYPES = sorted(IMAGES | CAPTURES | {"log", "txt", "json", "csv"})
MAX_BYTES = 8 * 1024 * 1024


def capture(data):
    stream = io.BytesIO(data)
    reader = (
        dpkt.pcapng.Reader if data.startswith(b"\x0a\x0d\x0d\x0a") else dpkt.pcap.Reader
    )
    frames = resets = syns = 0
    first_reset = None
    try:
        packets = reader(stream)
        if packets.datalink() != 1:
            raise ValueError("Expected Ethernet")
        for _, raw in islice(packets, 5000):
            frames += 1
            ip = dpkt.ethernet.Ethernet(raw).data
            tcp = getattr(ip, "data", None)
            if isinstance(tcp, dpkt.tcp.TCP):
                if tcp.flags & dpkt.tcp.TH_RST:
                    resets += 1
                    first_reset = first_reset or frames
                syns += bool(tcp.flags & dpkt.tcp.TH_SYN)
    except Exception as exc:
        raise ValueError("Invalid or unsupported Ethernet capture") from exc
    summary = f"Frames {frames}, TCP SYN flags {syns}, TCP resets {resets}"
    if first_reset:
        summary += f", frame {first_reset} tcp.flags.reset=1"
    return summary


def image(data):
    with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as im:
        if im.width * im.height > 6000000:
            raise ValueError("Image exceeds 6 MP")
        im.thumbnail((1920, 1920))
        return im.convert("RGB")


def ocr(data):
    from rapidocr_onnxruntime import RapidOCR

    try:
        lines, _ = RapidOCR()(image(data))
    except Exception as exc:
        raise ValueError("OCR failed") from exc
    return "\n".join(line[1] for line in lines or []) or "No readable text"


def record(row, session):
    if not isinstance(row, dict):
        return session.scrub(row)
    result = session.scrub(row)
    if None in row:
        raise ValueError("Malformed CSV")
    if isinstance(row.get("vendor"), str):
        try:
            result["cim"] = session.scrub(
                normalize(row["vendor"], row.get("fields", row))
            )
        except (ValueError, AttributeError):
            pass
    return result


def extract(name, data, session, *, examine=None):
    kind = Path(name).suffix.lower()[1:]
    if kind not in TYPES or not data or len(data) > MAX_BYTES:
        raise ValueError("Select a supported nonempty file up to 8 MiB")
    if kind in CAPTURES:
        return capture(data)
    if kind in IMAGES:
        text = ocr(data)
    else:
        if len(data) > 256 * 1024:
            raise ValueError("Text exceeds 256 KiB")
        text = data.decode("utf-8-sig")
    if kind in {"json", "csv"}:
        rows = (
            json.loads(text)
            if kind == "json"
            else list(islice(csv.DictReader(io.StringIO(text)), 100))
        )
        if not isinstance(rows, list):
            rows = [rows]
        if examine:
            examine(text)
        return json.dumps([record(r, session) for r in rows[:100]], ensure_ascii=False)[
            :12000
        ]
    if examine:
        examine(text)
    return "\n".join(session.scrub(line) for line in text.splitlines())[:12000]
