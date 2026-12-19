"""Recognize P1 boot menus without guessing from elapsed time."""
import os
import re
import shutil
import subprocess
import time


class MonitorClosedError(RuntimeError):
    """Raised when the QEMU HMP monitor disconnects or hits EOF."""


def recognize(screen, psm="11"):
    return subprocess.check_output(
        ["tesseract", str(screen), "stdout", "--psm", str(psm)],
        stderr=subprocess.DEVNULL, text=True, timeout=15,
        env={**os.environ, "OMP_THREAD_LIMIT": "1"},
    ).lower()


def is_shell_prompt(line):
    # Tesseract reads the Debian prompt's dollar sign as § on CI.
    return line.endswith(("$", "#")) or bool(
        re.fullmatch(r"user@debian:\s*~\s*§", line)
    )


def is_ventoy_text(text):
    norm = " ".join(text.lower().split())
    return any(token in norm for token in (
        "ventoy", "memdisk", "boot in normal", "grub2 mode",
        "return to previous", "launcher.iso", "f1 help", "f2 browse",
        "usb / startup",
    ))


def classify(text):
    norm = " ".join(text.lower().split())
    if is_ventoy_text(norm):
        return "ventoy"
    if "user@debian" in norm or " login:" in norm:
        return "console"
    if (re.search(r"\b(?:toram|ram mode)\b", norm)
            and any(t in norm for t in ("launcher", "live system", "fail-safe", "utilities"))):
        return "grub"
    return "unknown"


def classify_installer_menu(text):
    norm = " ".join(text.lower().split())
    if is_ventoy_text(norm):
        return "ventoy"
    if "user@debian" in norm or " login:" in norm:
        return "console"
    if re.search(r"\badvanced\s+install\b", norm):
        return "grub-advanced"
    if any(t in norm for t in ("live system", "utilities")):
        return "grub"
    return "unknown"


def check_unsigned_efi_monitor_close(exc, serial_data, *, secure, rejection_finder):
    """Decide whether a monitor disconnect during unsigned-efi testing is expected."""
    marker = "VELRU_UNSIGNED_EFI_STARTED"
    if secure:
        if marker in serial_data:
            raise RuntimeError("Unsigned EFI fixture executed despite Secure Boot enforcement") from exc
        reason = rejection_finder("", serial_data)
        if reason:
            return reason
        raise exc
    if marker in serial_data:
        return None
    raise exc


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


def select_installer_menu(
    hmp,
    key,
    screen,
    *,
    reader=recognize,
    sleep=time.sleep,
    timeout=150,
    poll_interval=0.5,
    save_prefix="p11-menu",
    target_states=("grub-advanced",),
    action_key="a",
):
    """Pause around OCR and select a Debian Live GRUB action without Ventoy Enter races."""
    started = time.monotonic()
    deadline = started + timeout
    last = ""
    previous = None
    seen = []
    while time.monotonic() < deadline:
        sleep(poll_interval)
        hmp("stop")
        try:
            hmp(f"screendump {screen}")
            text = reader(screen)
            state = classify_installer_menu(text)
            last = " ".join(text.split())[:320]
            now = time.monotonic()
            if now >= deadline:
                shutil.copyfile(screen, f"{save_prefix}-final.ppm")
                break
            if state != previous:
                print(f"{save_prefix} +{now - started:.1f}s {state}: {last}", flush=True)
                previous = state
                if state not in seen:
                    seen.append(state)
                shutil.copyfile(screen, f"{save_prefix}-{state}.ppm")
            if state == "console":
                shutil.copyfile(screen, f"{save_prefix}-final.ppm")
        finally:
            hmp("cont")
        if state in target_states:
            if action_key:
                key(action_key)
            return last
        if state == "console":
            raise RuntimeError(
                f"Guest reached live console before GRUB target {target_states} "
                f"(seen={seen}, last_ocr={last})"
            )
    raise RuntimeError(
        f"Installer menu deadline exceeded waiting for {target_states} "
        f"(state={previous}, seen={seen}, last_ocr={last})"
    )


def wait_for_grub_state(
    tokens,
    hmp,
    key,
    screen,
    *,
    reader=recognize,
    sleep=time.sleep,
    timeout=20.0,
    retry_key=None,
    retry_tokens=None,
    retry_interval=6.0,
):
    """Wait for target GRUB text while pausing around OCR; retry only on confirmed parent menu."""
    deadline = time.monotonic() + timeout
    last_attempt = time.monotonic()
    state = ""
    while time.monotonic() < deadline:
        sleep(0.4)
        hmp("stop")
        try:
            hmp(f"screendump {screen}")
            state = reader(screen)
            state_norm = " ".join(state.lower().split())
            now = time.monotonic()
        finally:
            hmp("cont")
        if any(tok in state_norm for tok in tokens):
            return True, state
        if (
            retry_key
            and retry_tokens
            and now < deadline
            and (now - last_attempt) >= retry_interval
            and any(tok in state_norm for tok in retry_tokens)
        ):
            key(retry_key)
            last_attempt = now
    return False, state
