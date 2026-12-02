"""Local Qoder pause must not launch an upstream request."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_all


class TestQoderPause(unittest.TestCase):
    def test_qoder_paused(self):
        with tempfile.TemporaryDirectory(prefix="rxs-qoder-test-") as root:
            flag = Path(root) / ".signin-paused"
            flag.touch()
            health = {"qoder": {"consecutive_failures": 2}}
            with patch.object(run_all, "QODER_SIGNIN_PAUSE_FILE", str(flag)), \
                 patch.object(run_all, "run_child") as child, \
                 patch.object(run_all, "load_health", return_value=health), \
                 patch.object(run_all, "save_health") as save, \
                 patch.object(run_all, "log"):
                self.assertEqual(run_all.task_qoder(), (0, "PAUSED"))
                child.assert_not_called()
                save.assert_called_once_with(health)
                self.assertEqual(health["qoder"]["outcome"], "PAUSED")
                self.assertEqual(health["qoder"]["consecutive_failures"], 2)

    def test_qoder_unpaused(self):
        with tempfile.TemporaryDirectory(prefix="rxs-qoder-test-") as root:
            with patch.object(run_all, "QODER_SIGNIN_PAUSE_FILE", str(Path(root) / "absent")), \
                 patch.object(run_all, "run_child", return_value=(0, "")) as child, \
                 patch.object(run_all, "_finish_task", return_value=0):
                self.assertEqual(run_all.task_qoder(), (0, None))
                child.assert_called_once()


if __name__ == "__main__":
    unittest.main()
