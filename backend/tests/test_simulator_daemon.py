import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path


class TestSimulatorDaemon(unittest.TestCase):
    def test_scenario_menu_returns_selected_synthetic_scenario(self):
        simulator_path = Path(__file__).resolve().parents[2] / "simulator_daemon.py"
        code = (
            "import simulator_daemon; "
            "print(simulator_daemon.choose_scenario(None))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=simulator_path.parent,
            input="2\n",
            capture_output=True,
            text=True,
            check=True,
        )

        self.assertTrue(result.stdout.rstrip().endswith("dictionary-attack"))

    def test_brute_force_generator_emits_eight_failures_then_one_success_half_a_second_apart(self):
        simulator_path = Path(__file__).resolve().parents[2] / "simulator_daemon.py"
        code = (
            "import json, simulator_daemon; "
            "print(json.dumps(simulator_daemon.gen_tp_brute_force()))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=simulator_path.parent,
            capture_output=True,
            text=True,
            check=True,
        )
        logs = json.loads(result.stdout)

        self.assertEqual(len(logs), 9)
        self.assertTrue(all(log["event_type"] == "auth" for log in logs))
        self.assertTrue(all("[SIMULATED]" in log["message"] for log in logs))
        self.assertTrue(all("Failed password" in log["message"] for log in logs[:8]))
        self.assertIn("Accepted password", logs[8]["message"])
        timestamps = [
            datetime.fromisoformat(log["timestamp"].replace("Z", "+00:00"))
            for log in logs
        ]
        self.assertEqual(
            [(timestamps[i + 1] - timestamps[i]).total_seconds() for i in range(8)],
            [0.5] * 8,
        )

    def test_selected_brute_force_sends_one_record_at_a_time_then_stops(self):
        simulator_path = Path(__file__).resolve().parents[2] / "simulator_daemon.py"
        code = "\n".join([
            "import json, sys",
            f"sys.path.insert(0, {str(simulator_path.parent)!r})",
            "import simulator_daemon",
            "sent = []; sleeps = []",
            "def fake_send(url, logs, async_mode):",
            "    sent.extend(logs)",
            "    return 201, {'count': len(logs), 'status': 'ok'}",
            "simulator_daemon.send_logs = fake_send",
            "simulator_daemon.time.sleep = sleeps.append",
            "def run_scenario(scenario, extra_args):",
            "    sent.clear(); sleeps.clear()",
            "    sys.argv = ['simulator_daemon.py', '--scenario', scenario, '--interval', '0'] + extra_args",
            "    simulator_daemon.main()",
            "    return {'sent': len(sent), 'sleeps': list(sleeps)}",
            "results = {",
            "    'brute_force': run_scenario('ssh-brute-force', ['--attempts', '5']),",
            "    'dictionary': run_scenario('dictionary-attack', []),",
            "}",
            "print(json.dumps(results))",
        ])
        with tempfile.TemporaryDirectory() as working_directory:
            result = subprocess.run(
                [sys.executable, "-c", code],
                cwd=working_directory,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
        summary = json.loads(result.stdout.splitlines()[-1])

        self.assertEqual(summary["brute_force"]["sent"], 6)
        self.assertEqual(summary["brute_force"]["sleeps"], [0.5] * 5)
        self.assertEqual(summary["dictionary"]["sent"], 8)
        self.assertEqual(summary["dictionary"]["sleeps"], [0.5] * 7)

    def test_dictionary_attack_generator_emits_synthetic_failed_login_batch(self):
        simulator_path = Path(__file__).resolve().parents[2] / "simulator_daemon.py"
        code = (
            "import json, simulator_daemon; "
            "print(json.dumps(simulator_daemon.gen_tp_dictionary_attack()))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=simulator_path.parent,
            capture_output=True,
            text=True,
            check=True,
        )
        logs = json.loads(result.stdout)

        self.assertEqual(len(logs), 8)
        self.assertEqual({log["source_ip"] for log in logs}, {"198.51.100.77"})
        self.assertEqual({log["user_id"] for log in logs}, {"demo_admin"})
        self.assertTrue(all(log["event_type"] == "auth" for log in logs))
        self.assertTrue(all(log["severity"] == "WARNING" for log in logs))
        self.assertTrue(all("Failed password" in log["message"] for log in logs))
        self.assertEqual(
            [log["raw_payload"].rsplit("=", 1)[-1] for log in logs],
            [f"demo-candidate-{index:02d}" for index in range(1, 9)],
        )
