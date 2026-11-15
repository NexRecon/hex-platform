"""DATA_MODE (ingestion/datamode.py): real is the default; lab (e2e only) never shares a store."""
import unittest

from ingestion import datamode


class Stores(unittest.TestCase):

    def test_real_is_the_default(self):
        self.assertEqual(datamode.stores({"MONGO_DB": "osint"}), {
            "mode": "real", "raw_bucket": "real-raw-data", "mongo_db": "osint_real",
            "observables_index": "ti-real-observables", "alerts_index": "ti-real-alerts",
            "reference_index": "ti-real-indicators"})

    def test_real_shares_no_store_with_lab(self):
        lab = datamode.stores({"MONGO_DB": "osint", "DATA_MODE": "lab"})
        real = datamode.stores({"MONGO_DB": "osint", "DATA_MODE": " REAL "})
        self.assertEqual(real["mode"], "real")
        for key in ("raw_bucket", "mongo_db", "observables_index", "alerts_index", "reference_index"):
            self.assertNotEqual(lab[key], real[key], key)

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            datamode.mode({"DATA_MODE": "prod"})


if __name__ == "__main__":
    unittest.main()
