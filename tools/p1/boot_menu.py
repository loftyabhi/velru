"""Recognize P1 boot menus without guessing from elapsed time."""
import os
import re
import shutil
import subprocess
import time


def recognize(screen):
    return subprocess.check_output(
        ["tesseract", str(screen), "stdout", "--psm", "11"],
        stderr=subprocess.DEVNULL, text=True, timeout=15,
        env={**os.environ, "OMP_THREAD_LIMIT": "1"},
    ).lower()


def is_shell_prompt(line):
    # Tesseract reads the Debian prompt's dollar sign as § on CI.
    return line.endswith(("$", "#")) or bool(
        re.fullmatch(r"user@debian:\s*~\s*§", line)
    )


def classify(text):
    text = " ".join(text.lower().split())
    if any(token in text for token in (
        "ventoy", "memdisk", "boot in normal", "grub2 mode",
        "return to previous", "launcher.iso", "f1 help", "f2 browse",
    )):
        return "ventoy"
    if "user@debian" in text or " login:" in text:
        return "console"
    if (re.search(r"\b(?:toram|ram mode)\b", text)
            and any(t in text for t in ("launcher", "live system", "fail-safe", "utilities"))):
        return "grub"
    return "unknown"


def select_mode(toram, hmp, key, screen, *, reader=recognize, sleep=time.sleep):
    # Ventoy has its own primary and secondary countdowns. An Enter key
    # based on an old Ventoy frame can select the default GRUB entry.
    started = time.monotonic()
    deadline = started + 150
    last = ""
    previous = None
    while time.monotonic() < deadline:
        sleep(0.25)
        hmp("stop")
        try:
            hmp(f"screendump {screen}")
            text = reader(screen)
            state = classify(text)
            last = " ".join(text.split())[:320]
            now = time.monotonic()
            if now >= deadline:
                break
            if state != previous:
                print(f"boot menu +{now - started:.1f}s {state}: {last}", flush=True)
                previous = state
                shutil.copyfile(screen, f"boot-{state}.ppm")
        finally:
            hmp("cont")
        if state == "grub":
            key("r" if toram else "ret")
            if toram:
                shutil.copyfile(screen, "grub-toram.ppm")
            return last if toram else ""
        if state == "console":
            if toram:
                raise RuntimeError("Guest reached console before GRUB RAM selection")
            return ""
    raise RuntimeError(f"Boot menu deadline exceeded (state={previous}, last_ocr={last})")
