"""Regression checks for the archived sample boundaries and paired estimates."""
import unittest

from evidence import load, read_rows, summarize, validate_controls, validate_device


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.profile, self.rows, self.stats = load()
        self.controls = read_rows("control.csv")

    def test_cold_rows_and_warmups_cannot_shift_measured_latency(self):
        for row in self.rows:
            if row["phase"] != "timed":
                row["end_to_end_ns"] = "999999999999"
        for row in self.controls:
            if row["run"] == "0":
                row["prove_ns"] = "999999999999"
        self.assertEqual(summarize(self.rows, self.controls), self.stats)

    def test_duplicate_control_rejected(self):
        self.controls[2] = self.controls[1]
        with self.assertRaisesRegex(ValueError, "Incomplete controls"):
            validate_controls(self.controls)

    def test_missing_proof_rejected(self):
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "sample order or count"):
            validate_device(self.rows, self.profile, "nano")

    def test_estimate_is_paired_by_transaction(self):
        self.rows[2]["control_ns"] = "1"
        with self.assertRaisesRegex(ValueError, "unmatched transport"):
            validate_device(self.rows, self.profile, "nano")


if __name__ == "__main__":
    unittest.main()
