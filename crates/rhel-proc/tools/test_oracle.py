import unittest

from oracle import dnf_only_reason


class RestartOracleTest(unittest.TestCase):
    def test_deleted_code_from_another_package_is_a_miss(self):
        with self.assertRaisesRegex(AssertionError, "missed deleted executable mapping"):
            dnf_only_reason("0-1 r-xp 0 08:01 42 /usr/lib64/other.so (deleted)", "123")

    def test_data_mapping_can_explain_a_dnf_only_pid(self):
        reason = dnf_only_reason("0-1 r--p 0 08:01 42 /usr/lib64/libz.so.1 (deleted)", "123")
        self.assertEqual(reason, "data mapping")
