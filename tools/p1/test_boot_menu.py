"""Regression cases from the P1 RAM matrix in Actions run 50500016782."""
import unittest
from unittest.mock import Mock, patch

from boot_menu import classify, is_shell_prompt, select_mode


VENTOY = "Velru USB / startup boot in memdisk mode starting in 1s www.ventoy.net"
TRANSITION = "Debian GNU/Linux 13 (trixie) amd64 enter: boot, e options, c emd-line"
GRUB = "Live system (amd64 fail-safe mode) Velru P1 launcher (RAM mode - toram) Utilities..."


class BootMenu(unittest.TestCase):
    def test_console_prompt(self):
        for line in ("user@debian:~§", "user@debian: ~$", "root@debian:~#"):
            self.assertTrue(is_shell_prompt(line))
        for line in ("debian login:", "user@debian:", "§", "user@debian:~$ cat"):
            self.assertFalse(is_shell_prompt(line))

    def test_no_speculative_keys(self):
        for text in [VENTOY, TRANSITION, "boot=live toram", "RAM mode", ""]:
            self.assertNotEqual(classify(text), "grub")
        self.assertEqual(classify("ventoy launcher.iso " + GRUB), "ventoy")
        self.assertEqual(classify(GRUB), "grub")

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
