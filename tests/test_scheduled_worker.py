"""Mock-only acceptance for the finite shared DNS scheduler and receipts."""
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import types
import unittest
from unittest.mock import patch
import sys

from zog.network_register.contracts import NetworkError
from zog.network_register import scheduled_worker as worker_module
from zog.network_register.scheduled_worker import (
    WorkerBlocked, _preview_scope, run_scheduled, station_cycle,
)
import test_engine as engine_fixtures


class RunReceiptTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.root.chmod(0o700)

    def run_worker(self, function, *, inspect_only=True, run_id=None):
        return run_scheduled(self.root, inspect_only=inspect_only,
                             operation=function, run_id=run_id)

    def test_default_inspection_and_idempotent_noop(self):
        operations = []
        def read(*, inspect_only):
            operations.append(inspect_only)
            return {"status": "idle", "counts": {}}
        first = self.run_worker(read)
        second = self.run_worker(read)
        self.assertEqual([first["status"], second["status"]], ["idle", "idle"])
        self.assertEqual(operations, [True, True])
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertEqual(len(list(self.root.glob("*.started.json"))), 2)
        self.assertEqual(len(list(self.root.glob("*.result.json"))), 2)
        for row in self.root.glob("*.json"):
            self.assertEqual(row.stat().st_mode & 0o777, 0o600)

    def test_busy_run_has_receipt_and_never_bypasses_lock(self):
        def busy(*, inspect_only):
            raise BlockingIOError("protected controller busy")
        result = self.run_worker(busy)
        self.assertEqual(result["status"], "busy")
        self.assertEqual(result["reason"], "controller-busy")
        self.assertEqual(result["counts"], {})

    def test_paused_and_resumed_do_not_dispatch_while_paused(self):
        states = iter(["paused", "succeeded", "succeeded"])
        calls = []
        def worker(*, inspect_only):
            status = next(states)
            if status == "succeeded":
                calls.append("reconciled")
            return {"status": status,
                    "counts": {"synchronized": 1} if calls and status != "paused" else {}}
        self.assertEqual(self.run_worker(worker, inspect_only=False)["status"], "paused")
        self.assertEqual(calls, [])
        self.assertEqual(self.run_worker(worker, inspect_only=False)["status"], "succeeded")
        self.assertEqual(self.run_worker(worker, inspect_only=False)["status"], "succeeded")
        self.assertEqual(calls, ["reconciled", "reconciled"])

    def test_stale_evidence_rejected_and_raw_error_never_recorded(self):
        secret = "CLOUDFLARE_API_TOKEN=should-not-log"
        def bad(*, inspect_only):
            raise RuntimeError(secret)
        outcome = self.run_worker(bad, inspect_only=False)
        self.assertEqual((outcome["status"], outcome["reason"]),
                         ("failed", "worker-failure"))
        self.assertNotIn(secret, json.dumps(outcome))
        self.assertNotIn(secret, "".join(p.read_text() for p in self.root.glob("*.json")))
        def stale(*, inspect_only):
            raise NetworkError("permission")
        outcome = self.run_worker(stale, inspect_only=False)
        self.assertEqual((outcome["status"], outcome["reason"]), ("blocked", "permission"))

    def test_attentive_results_fail_closed_on_pending_or_uncertain(self):
        def pending(*, inspect_only):
            return {"status": "attention", "counts": {"uncertain": 1}}
        result = self.run_worker(pending, inspect_only=False)
        self.assertEqual(result["status"], "attention")
        def bad(*, inspect_only):
            return {"status": "succeeded", "counts": {"uncertain": 1}}
        self.assertEqual(self.run_worker(bad, inspect_only=False)["status"], "blocked")

    def test_crash_leaves_start_receipt_for_manual_inspection(self):
        run_id = "ae18bac1-1247-4a5b-9406-3e73a22b0e61"
        def killed(*, inspect_only):
            raise KeyboardInterrupt("service killed before report")
        with self.assertRaises(KeyboardInterrupt):
            self.run_worker(killed, inspect_only=False, run_id=run_id)
        self.assertTrue((self.root / (run_id + ".started.json")).exists())
        self.assertFalse((self.root / (run_id + ".result.json")).exists())
        # Restart uses a fresh attempt identity; old incompleteness remains.
        self.assertEqual(self.run_worker(
            lambda **_: {"status": "idle", "counts": {}})["status"], "idle")
        self.assertTrue((self.root / (run_id + ".started.json")).exists())

    def test_start_receipt_failure_prevents_any_operation(self):
        calls = []
        id_value = "b11e5459-d329-44e5-9f8c-45182311ee7c"
        (self.root / (id_value + ".started.json")).write_text("older receipt")
        with self.assertRaises(FileExistsError):
            self.run_worker(lambda **_: calls.append(1), run_id=id_value)
        self.assertEqual(calls, [])
        self.assertEqual((self.root / (id_value + ".started.json")).read_text(),
                         "older receipt")
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def test_result_publication_collision_preserves_existing_bytes(self):
        outcome = self.run_worker(lambda **_: {"status": "idle", "counts": {}})
        name = outcome["run_id"] + ".result.json"
        original = (self.root / name).read_bytes()
        dirfd = worker_module._receipt_directory(self.root)
        try:
            with self.assertRaises(FileExistsError):
                worker_module._write_receipt(dirfd, name, {"status": "replacement"})
        finally:
            os.close(dirfd)
        self.assertEqual((self.root / name).read_bytes(), original)
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def interrupted_child(self, phase):
        """Exit without Python cleanup at a selected result-publication boundary."""
        run_id = "091f599e-5f61-4591-b8d2-481d5864f0db"
        code = textwrap.dedent("""\
            import os
            from pathlib import Path
            import sys
            from zog.network_register import scheduled_worker as worker

            root, run_id, phase = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
            original_open, original_link = os.open, os.link

            def interrupted_open(name, *args, **kwargs):
                fd = original_open(name, *args, **kwargs)
                if '.result.json' in str(name) and phase == 'after-open':
                    os._exit(74)
                return fd

            def interrupted_link(source, destination, *args, **kwargs):
                terminal = str(destination).endswith('.result.json')
                if terminal and phase == 'before-link':
                    os._exit(74)
                original_link(source, destination, *args, **kwargs)
                if terminal and phase == 'after-link':
                    os._exit(74)

            os.open, os.link = interrupted_open, interrupted_link

            def operation(**_):
                (root / 'operation-called').write_text('completed')
                return {'status': 'succeeded', 'counts': {'synchronized': 1}}

            worker.run_scheduled(root, inspect_only=False, operation=operation,
                                 run_id=run_id)
            """)
        environment = dict(os.environ)
        imported_root = str(Path(worker_module.__file__).resolve().parents[2])
        environment["PYTHONPATH"] = os.pathsep.join(
            [imported_root] + ([environment["PYTHONPATH"]] if environment.get("PYTHONPATH") else []))
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        child = subprocess.run(
            [sys.executable, "-c", code, str(self.root), run_id, phase],
            env=environment, capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(child.returncode, 74, child.stdout + child.stderr)
        self.assertEqual(child.stdout + child.stderr, "")
        self.assertEqual((self.root / "operation-called").read_text(), "completed")
        started = self.root / (run_id + ".started.json")
        self.assertEqual(json.loads(started.read_text())["status"], "started")
        return run_id, started.read_bytes()

    def test_process_exit_during_result_write_leaves_no_final_result(self):
        run_id, original = self.interrupted_child("after-open")
        self.assertFalse((self.root / (run_id + ".result.json")).exists())
        temporary = list(self.root.glob(".*.tmp"))
        self.assertEqual(len(temporary), 1)
        self.assertEqual(temporary[0].stat().st_size, 0)
        self.assertEqual(temporary[0].stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.run_worker(
            lambda **_: {"status": "idle", "counts": {}})["status"], "idle")
        self.assertEqual((self.root / (run_id + ".started.json")).read_bytes(), original)
        self.assertFalse((self.root / (run_id + ".result.json")).exists())

    def test_process_exit_before_publication_keeps_complete_result_private(self):
        run_id, _ = self.interrupted_child("before-link")
        self.assertFalse((self.root / (run_id + ".result.json")).exists())
        temporary = list(self.root.glob(".*.tmp"))
        self.assertEqual(len(temporary), 1)
        self.assertEqual(json.loads(temporary[0].read_text())["status"], "succeeded")

    def test_process_exit_after_publication_leaves_complete_final_result(self):
        run_id, _ = self.interrupted_child("after-link")
        result = json.loads((self.root / (run_id + ".result.json")).read_text())
        self.assertEqual(result["run_id"], run_id)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["counts"], {"synchronized": 1})

    def test_missing_or_symlinked_receipt_directory_rejects_before_dispatch(self):
        calls = []
        missing = self.root / "missing"
        with self.assertRaises(WorkerBlocked):
            run_scheduled(missing, operation=lambda **_: calls.append(1))
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(WorkerBlocked):
            run_scheduled(alias, operation=lambda **_: calls.append(1))
        self.assertFalse(calls)

    def test_rejected_receipt_directory_closes_opened_descriptor(self):
        real_open, real_fstat = os.open, os.fstat
        for failure in ("mode", "owner", "fstat", "stat"):
            with self.subTest(failure=failure):
                opened = []
                self.root.chmod(0o755 if failure == "mode" else 0o700)

                def capture_open(*args, **kwargs):
                    fd = real_open(*args, **kwargs)
                    opened.append(fd)
                    return fd

                def inspect_opened(fd):
                    if failure == "fstat":
                        raise OSError(errno.EIO, "injected descriptor read failure")
                    details = real_fstat(fd)
                    if failure == "owner":
                        fields = list(details)
                        fields[4] = os.geteuid() + 1
                        return os.stat_result(fields)
                    return details

                try:
                    with patch.object(worker_module.os, "open", capture_open), \
                            patch.object(worker_module.os, "fstat", inspect_opened):
                        if failure == "stat":
                            with patch.object(worker_module.os, "stat", side_effect=OSError(
                                    errno.EIO, "injected pathname read failure")):
                                with self.assertRaises(WorkerBlocked):
                                    worker_module._receipt_directory(self.root)
                        else:
                            with self.assertRaises(WorkerBlocked):
                                worker_module._receipt_directory(self.root)
                    self.assertEqual(len(opened), 1)
                    with self.assertRaises(OSError) as closed:
                        real_fstat(opened[0])
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                finally:
                    self.root.chmod(0o700)
                    for fd in opened:
                        try:
                            os.close(fd)
                        except OSError:
                            pass

    def test_accepted_receipt_directory_transfers_descriptor_to_caller(self):
        fd = worker_module._receipt_directory(self.root)
        try:
            opened, selected = os.fstat(fd), self.root.stat()
            self.assertEqual((opened.st_dev, opened.st_ino),
                             (selected.st_dev, selected.st_ino))
            self.assertEqual(opened.st_mode & 0o777, 0o700)
        finally:
            os.close(fd)


class StationConsumerTests(unittest.TestCase):
    """A controlled station API stand-in; no Django dependency or provider I/O."""
    def setUp(self):
        self.state = {"writer": "shared", "stage": "active"}
        self.calls = []
        self.config = {"state_directory": "/selected/state"}
        self.legacy = False
        self.busy = False
        self.stale = False
        self.source = types.SimpleNamespace(
            use_observed_address=False, host=lambda *a: self._host(*a))
        self.gate = types.SimpleNamespace(check=lambda *a: self._check(*a))
        self.engine = types.SimpleNamespace(
            gate=self.gate, preview=lambda *a, **k: self._preview(*a, **k))
        self.selection = types.SimpleNamespace(
            connection=types.SimpleNamespace(owner_id="owner"),
            binding=types.SimpleNamespace(id="binding"),
            host_ids=("12345678-1234-1234-1234-123456789abc",))
        self.result = {"synchronized": 1}
        self.addl_result = {"unpublished": 1}

    @contextmanager
    def _lock(self, config, *, modes):
        self.calls.append("lock")
        self.assertEqual(modes, ("shared", "paused"))
        self.assertIs(config, self.config)
        if self.busy:
            raise BlockingIOError()
        if self.legacy:
            raise ValueError("legacy controller refused")
        try:
            yield Path("/selected/state")
        finally:
            self.calls.append("unlock")

    def _host(self, *args):
        self.calls.append("host-evidence")
        if self.stale:
            raise NetworkError("permission")
        return types.SimpleNamespace(
            publish_enabled=True, desired_revision=4,
            desired=types.SimpleNamespace(name="one.hosts.example.test"))

    def _check(self, *args):
        self.calls.append("evidence-gate")

    def _preview(self, *args, **kwargs):
        self.calls.append("provider-inspect")
        return types.SimpleNamespace(outcome="candidate")

    def fake_modules(self):
        module = types.ModuleType("zog.station_access.host_registry")
        module.dns_controller_lock = types.SimpleNamespace(writer_lock=lambda *_: None)
        module.dns_reconcile = types.SimpleNamespace(
            configuration=lambda: self.config, controller_lock=self._lock)
        module.dns_cutover = types.SimpleNamespace(
            controller_state=lambda _: self.state)
        module.dns_shared = types.SimpleNamespace(
            open_runtime=lambda *_: (self.selection, self.source, self.engine),
            reconcile_locked=lambda *_: self._reconcile_primary())
        module.dns_destinations = types.SimpleNamespace(
            DnsDestination=types.SimpleNamespace(
                objects=types.SimpleNamespace(filter=lambda **_: types.SimpleNamespace(
                    order_by=lambda *_: []))),
            reconcile_all=lambda *_: self._reconcile_additional())
        pkg = types.ModuleType("zog.station_access")
        pkg.__path__ = []
        module.__path__ = []
        return {"django": types.SimpleNamespace(setup=lambda: self.calls.append("setup")),
                "zog.station_access": pkg,
                "zog.station_access.host_registry": module}

    def _reconcile_primary(self):
        self.calls.append("primary-apply")
        return self.result

    def _reconcile_additional(self):
        self.calls.append("additional-apply")
        return self.addl_result

    def run_cycle(self, *, inspect_only=False):
        with patch.dict(sys.modules, self.fake_modules()):
            return station_cycle(inspect_only=inspect_only)

    def test_apply_uses_one_lock_across_primary_and_additional_destination(self):
        value = self.run_cycle()
        self.assertEqual(value, {"status": "succeeded",
                                 "counts": {"synchronized": 1, "unpublished": 1}})
        self.assertEqual(self.calls, ["setup", "lock", "primary-apply",
                                      "additional-apply", "unlock"])

    def test_inspect_only_uses_signed_evidence_and_never_calls_mutation(self):
        value = self.run_cycle(inspect_only=True)
        self.assertEqual(value["counts"], {"candidate": 1})
        self.assertIn("host-evidence", self.calls)
        self.assertIn("evidence-gate", self.calls)
        self.assertIn("provider-inspect", self.calls)
        self.assertTrue(self.source.use_observed_address)
        self.assertNotIn("primary-apply", self.calls)
        self.assertNotIn("additional-apply", self.calls)

    def test_stale_signed_host_evidence_blocks_inspect(self):
        self.stale = True
        with self.assertRaises(NetworkError):
            self.run_cycle(inspect_only=True)
        self.assertNotIn("provider-inspect", self.calls)

    def test_pause_does_not_load_provider_or_ledger_and_resume_uses_lock(self):
        self.state["writer"] = "paused"
        self.assertEqual(self.run_cycle(), {"status": "paused", "counts": {}})
        self.assertNotIn("primary-apply", self.calls)
        self.state["writer"] = "shared"
        self.calls.clear()
        self.assertEqual(self.run_cycle()["status"], "succeeded")
        self.assertIn("primary-apply", self.calls)

    def test_legacy_and_frozen_never_fall_back(self):
        self.legacy = True
        with self.assertRaises(WorkerBlocked):
            self.run_cycle()
        self.assertNotIn("primary-apply", self.calls)
        self.legacy = False
        self.state["writer"] = "frozen"
        with self.assertRaises(WorkerBlocked):
            self.run_cycle()
        self.assertNotIn("primary-apply", self.calls)

    def test_busy_scheduler_refuses_secondary_writer(self):
        self.busy = True
        with self.assertRaises(BlockingIOError):
            self.run_cycle()
        self.assertNotIn("primary-apply", self.calls)

    def test_unknown_result_is_not_reported_as_success(self):
        self.result = {"secret-or-unsupported": 1}
        with self.assertRaises(WorkerBlocked):
            self.run_cycle()
        self.assertIn("unlock", self.calls)

    def test_repeated_same_selected_state_is_idempotently_reported(self):
        first = self.run_cycle()
        second = self.run_cycle()
        self.assertEqual(first, second)
        self.assertEqual(self.calls.count("primary-apply"), 2)

    def test_actual_engine_pending_states_remain_attention_outcomes(self):
        for expected in ("prepared", "verifying"):
            with self.subTest(state=expected):
                fixture = engine_fixtures.EngineTests()
                fixture.setUp()
                try:
                    operation = fixture.prepare()
                    if expected == "prepared":
                        fixture.provider.read_error = NetworkError("transient")
                    else:
                        fixture.provider.apply_write = False
                        fixture.provider.error = NetworkError("uncertain")
                    pending = fixture.apply(operation)
                    self.assertEqual(pending["state"], expected)
                    self.result = {pending["state"]: 1}
                    self.addl_result = {}
                    with tempfile.TemporaryDirectory() as directory:
                        with patch.dict(sys.modules, self.fake_modules()):
                            receipt = run_scheduled(directory, inspect_only=False)
                        self.assertEqual(receipt["status"], "attention")
                        self.assertEqual(receipt["counts"], {expected: 1})
                        saved = Path(directory) / (receipt["run_id"] + ".result.json")
                        self.assertEqual(json.loads(saved.read_text()), receipt)
                    # Before its persisted due time, another engine invocation
                    # retains the operation identity and never repeats dispatch.
                    self.assertEqual(fixture.apply(pending), pending)
                    self.assertEqual(fixture.provider.calls,
                                     [] if expected == "prepared" else ["create"])
                finally:
                    fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()
