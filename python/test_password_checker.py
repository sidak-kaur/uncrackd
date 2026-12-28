"""Tests for password_checker.py. Run with: python -m unittest"""

import unittest

from password_checker import check_password


class PasswordCheckerTests(unittest.TestCase):
    def assert_ratings(self, passwords, *allowed):
        for password in passwords:
            with self.subTest(password=password):
                self.assertIn(check_password(password).rating, allowed)

    def test_common_passwords_are_weak(self):
        self.assert_ratings(
            ["password", "P@ssw0rd123!", "Password2024!", "Welcome@123"], "WEAK"
        )

    def test_swaps_and_reversed_words_are_weak(self):
        self.assert_ratings(
            ["We1come2024!", "1etmein1etmein", "Drowssap2024!"], "WEAK"
        )

    def test_keyboard_patterns_are_weak(self):
        self.assert_ratings(
            ["qwerty123456", "1qaz2wsx3edc", "q1w2e3r4t5y6", "qazwsxedcrfv",
             "!QAZ2wsx#EDC", "!@#$%^&*()"],
            "WEAK",
        )

    def test_repeats_are_weak(self):
        self.assert_ratings(["a" * 16, "abcabcabcabc", "        "], "WEAK")

    def test_dates_count_as_one_character(self):
        one_digit = check_password("vkqz1").bits
        for date in ("25121998", "19981225", "1998"):
            with self.subTest(date=date):
                self.assertAlmostEqual(check_password("vkqz" + date).bits, one_digit)

    def test_names_and_words_are_not_strong(self):
        self.assert_ratings(
            ["Liverpool1892!", "ashley jessica", "hunter2hunter3",
             "Sharma@9876", "Simran#4821", "loopreviL1892!"],
            "WEAK", "MODERATE",
        )

    def test_several_unrelated_words_are_strong(self):
        self.assert_ratings(["maple cricket ladder frozen violin"], "STRONG")

    def test_spaces_make_little_difference(self):
        self.assert_ratings(
            ["correct horse battery staple", "correcthorsebatterystaple"],
            "MODERATE",
        )

    def test_random_passwords_are_strong(self):
        self.assert_ratings(
            ["xK9#mQ2$vL7@", "jfkdlsieurnvmcxz"], "STRONG", "VERY STRONG"
        )

    def test_short_passwords_are_always_weak(self):
        self.assert_ratings(["", "a", "xK9#mQ2"], "WEAK")

    def test_letters_without_case_count(self):
        self.assert_ratings(["नमकगलतपथबड"], "MODERATE", "STRONG")


if __name__ == "__main__":
    unittest.main()
