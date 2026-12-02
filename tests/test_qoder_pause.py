"""Local Qoder pause must not launch an upstream request."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_all


def test_qoder_paused(tmp_path):
    flag = tmp_path / ".signin-paused"
    flag.touch()
    health = {"qoder": {"consecutive_failures": 2}}
    with patch.object(run_all, "QODER_SIGNIN_PAUSE_FILE", str(flag)), \
         patch.object(run_all, "run_child") as child, \
         patch.object(run_all, "load_health", return_value=health), \
         patch.object(run_all, "save_health") as save, \
         patch.object(run_all, "log"):
        assert run_all.task_qoder() == (0, "PAUSED")
        child.assert_not_called()
        save.assert_called_once_with(health)
        assert health["qoder"]["outcome"] == "PAUSED"
        assert health["qoder"]["consecutive_failures"] == 2


def test_qoder_unpaused(tmp_path):
    with patch.object(run_all, "QODER_SIGNIN_PAUSE_FILE", str(tmp_path / "absent")), \
         patch.object(run_all, "run_child", return_value=(0, "")) as child, \
         patch.object(run_all, "_finish_task", return_value=0):
        assert run_all.task_qoder() == (0, None)
        child.assert_called_once()
