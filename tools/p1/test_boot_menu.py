"""Regression cases from P1 RAM matrix (50500016782) and Ventoy/unsigned-efi (50508260214)."""
import unittest
from unittest.mock import Mock, patch

from boot_menu import (
    MonitorClosedError,
    check_unsigned_efi_monitor_close,
    classify,
    classify_installer_menu,
    is_shell_prompt,
    is_ventoy_text,
    select_installer_menu,
    select_mode,
    wait_for_grub_state,
)


VENTOY = "Velru USB / startup boot in memdisk mode starting in 1s www.ventoy.net"
VENTOY_CI_OCR = "v velru usb / startup use the arrow keys to choose an entry. starting in 4s 1.4.19 uefi"
TRANSITION = "Debian GNU/Linux 13 (trixie) amd64 enter: boot, e options, c emd-line"
GRUB = "Live system (amd64 fail-safe mode) Velru P1 launcher (RAM mode - toram) Utilities..."
DEBIAN_GRUB_PARTIAL = "Live system (amd64) Live system (amd64 fail-safe mode) Utilities..."
DEBIAN_GRUB_ADVANCED = "Live system (amd64) Advanced install options Utilities..."


class BootMenu(unittest.TestCase):
    def test_console_prompt(self):
        for line in ("user@debian:~§", "user@debian: ~$", "root@debian:~#"):
            self.assertTrue(is_shell_prompt(line))
        for line in ("debian login:", "user@debian:", "§", "user@debian:~$ cat"):
            self.assertFalse(is_shell_prompt(line))

    def test_no_speculative_keys(self):
        for text in [VENTOY, VENTOY_CI_OCR, TRANSITION, "boot=live toram", "RAM mode", ""]:
            self.assertNotEqual(classify(text), "grub")
        self.assertTrue(is_ventoy_text(VENTOY_CI_OCR))
        self.assertEqual(classify("ventoy launcher.iso " + GRUB), "ventoy")
        self.assertEqual(classify(GRUB), "grub")

    def test_classify_installer_menu(self):
        self.assertEqual(classify_installer_menu(VENTOY), "ventoy")
        self.assertEqual(classify_installer_menu(VENTOY_CI_OCR), "ventoy")
        self.assertEqual(classify_installer_menu(TRANSITION), "unknown")
        self.assertEqual(classify_installer_menu(DEBIAN_GRUB_PARTIAL), "grub")
        self.assertEqual(classify_installer_menu(DEBIAN_GRUB_ADVANCED), "grub-advanced")
        self.assertEqual(classify_installer_menu("ventoy " + DEBIAN_GRUB_ADVANCED), "ventoy")
        self.assertEqual(classify_installer_menu("user@debian:~§"), "console")

    @patch("boot_menu.shutil.copyfile")
    def test_select_only_on_grub_and_resume_guest_before_key(self, copy):
        for ram, expected in [(True, "r"), (False, "ret")]:
            events = []
            frames = iter([VENTOY, TRANSITION, "", GRUB])

            def read(_):
                events.append("ocr")
                return next(frames)

            select_mode(ram, events.append, events.append, "screen.ppm",
                        reader=read, sleep=lambda _: None)
            self.assertEqual(events, ["stop", "screendump screen.ppm", "ocr", "cont"] * 4 + [expected])
        copy.assert_any_call("screen.ppm", "grub-toram.ppm")

    @patch("boot_menu.shutil.copyfile")
    def test_installer_waits_for_advanced_install_without_ventoy_enter(self, copy):
        events = []
        frames = iter([VENTOY_CI_OCR, TRANSITION, "", DEBIAN_GRUB_PARTIAL, DEBIAN_GRUB_ADVANCED])

        def read(_):
            events.append("ocr")
            return next(frames)

        sleeps = []
        select_installer_menu(
            events.append,
            events.append,
            "screen.ppm",
            reader=read,
            sleep=sleeps.append,
            save_prefix="p11-install-ventoy",
        )
        self.assertEqual(events, ["stop", "screendump screen.ppm", "ocr", "cont"] * 5 + ["a"])
        self.assertEqual(sleeps, [0.5] * 5)
        copy.assert_any_call("screen.ppm", "p11-install-ventoy-ventoy.ppm")
        copy.assert_any_call("screen.ppm", "p11-install-ventoy-grub.ppm")
        copy.assert_any_call("screen.ppm", "p11-install-ventoy-grub-advanced.ppm")

    @patch("boot_menu.shutil.copyfile")
    def test_installer_console_fails_without_key(self, copy):
        key = Mock()
        with self.assertRaisesRegex(RuntimeError, "before GRUB target"):
            select_installer_menu(
                Mock(),
                key,
                "screen.ppm",
                reader=Mock(side_effect=[VENTOY, TRANSITION, "user@debian:~§"]),
                sleep=Mock(),
                save_prefix="p11-install-ventoy",
            )
        key.assert_not_called()
        copy.assert_any_call("screen.ppm", "p11-install-ventoy-final.ppm")

    def test_installer_ocr_error_resumes_guest(self):
        monitor = Mock()
        with self.assertRaises(TimeoutError):
            select_installer_menu(
                monitor,
                Mock(),
                "screen.ppm",
                reader=Mock(side_effect=TimeoutError),
                sleep=Mock(),
            )
        monitor.assert_called_with("cont")

    @patch("boot_menu.time.monotonic", side_effect=[0, 149, 151])
    @patch("boot_menu.shutil.copyfile")
    def test_installer_late_result_resumes_without_key(self, copy, _clock):
        monitor, key = Mock(), Mock()
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            select_installer_menu(
                monitor,
                key,
                "screen.ppm",
                reader=Mock(return_value=DEBIAN_GRUB_ADVANCED),
                sleep=Mock(),
            )
        monitor.assert_called_with("cont")
        key.assert_not_called()
        copy.assert_any_call("screen.ppm", "p11-menu-final.ppm")

    @patch("boot_menu.time.monotonic", side_effect=[0, 0, 1, 7, 8, 9, 10, 11, 12, 13])
    def test_wait_for_grub_state_retries_only_on_parent_menu(self, _clock):
        monitor, key = Mock(), Mock()
        frames = ["", "", DEBIAN_GRUB_ADVANCED, "text installer graphical install"]
        ok, text = wait_for_grub_state(
            ("text installer", "graphical install"),
            monitor,
            key,
            "screen.ppm",
            reader=Mock(side_effect=frames),
            sleep=Mock(),
            timeout=20.0,
            retry_key="a",
            retry_tokens=("advanced install",),
            retry_interval=6.0,
        )
        self.assertTrue(ok)
        self.assertIn("text installer", text)
        key.assert_called_once_with("a")
        self.assertEqual(monitor.call_args_list[-1].args, ("cont",))

    def test_wait_for_grub_state_resumes_on_reader_error(self):
        monitor = Mock()
        with self.assertRaises(TimeoutError):
            wait_for_grub_state(
                ("text installer",),
                monitor,
                Mock(),
                "screen.ppm",
                reader=Mock(side_effect=TimeoutError),
                sleep=Mock(),
            )
        monitor.assert_called_with("cont")

    def test_unsigned_efi_monitor_close_baseline(self):
        finder = lambda _s, serial: "security violation" if "security violation" in serial.lower() else None
        for exc in (BrokenPipeError("pipe"), ConnectionResetError("reset"), MonitorClosedError("closed")):
            self.assertIsNone(
                check_unsigned_efi_monitor_close(
                    exc, "VELRU_UNSIGNED_EFI_STARTED\n", secure=False, rejection_finder=finder
                )
            )
            with self.assertRaises(type(exc)):
                check_unsigned_efi_monitor_close(exc, "no marker\n", secure=False, rejection_finder=finder)

    def test_unsigned_efi_monitor_close_secure(self):
        finder = lambda _s, serial: "security violation" if "security violation" in serial.lower() else None
        exc = BrokenPipeError("pipe")
        with self.assertRaisesRegex(RuntimeError, "despite Secure Boot"):
            check_unsigned_efi_monitor_close(
                exc, "VELRU_UNSIGNED_EFI_STARTED\n", secure=True, rejection_finder=finder
            )
        with self.assertRaises(BrokenPipeError):
            check_unsigned_efi_monitor_close(exc, "blank\n", secure=True, rejection_finder=finder)
        self.assertEqual(
            check_unsigned_efi_monitor_close(
                exc, "Security Violation\n", secure=True, rejection_finder=finder
            ),
            "security violation",
        )

    @patch("boot_menu.shutil.copyfile")
    def test_missed_ram_menu_is_a_failure(self, _copy):
        key = Mock()
        with self.assertRaisesRegex(RuntimeError, "before GRUB RAM"):
            select_mode(True, Mock(), key, "screen.ppm",
                        reader=Mock(side_effect=[VENTOY, TRANSITION, "user@debian:~§"]), sleep=Mock())
        key.assert_not_called()

    def test_ocr_error_resumes_guest(self):
        monitor = Mock()
        with self.assertRaises(TimeoutError):
            select_mode(True, monitor, Mock(), "screen.ppm",
                        reader=Mock(side_effect=TimeoutError), sleep=Mock())
        monitor.assert_called_with("cont")

    @patch("boot_menu.time.monotonic", side_effect=[0, 151])
    def test_deadline_never_selects_default(self, _clock):
        key = Mock()
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            select_mode(True, Mock(), key, "screen.ppm")
        key.assert_not_called()

    @patch("boot_menu.time.monotonic", side_effect=[0, 149, 151])
    def test_late_grub_result_resumes_without_key(self, _clock):
        monitor, key = Mock(), Mock()
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            select_mode(True, monitor, key, "screen.ppm",
                        reader=Mock(return_value=GRUB), sleep=Mock())
        monitor.assert_called_with("cont")
        key.assert_not_called()
