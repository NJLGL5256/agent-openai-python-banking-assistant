import ast
import importlib
import logging
import os
import sys
import types
import unittest
from pathlib import Path
from typing import Annotated, Optional
from unittest.mock import patch


class SimulationBoundary(unittest.TestCase):
    def setUp(self):
        self.requests = types.ModuleType("requests")
        self.calls = []
        self.fail = False
        def post(url, **kwargs):
            self.calls.append((url, kwargs))
            if self.fail:
                raise ConnectionError("SYNTHETIC FAILURE")
            return types.SimpleNamespace(raise_for_status=lambda: None)
        self.requests.post = post
        self.modules = patch.dict(sys.modules, {"requests": self.requests})
        self.modules.start(); self.addCleanup(self.modules.stop)
        sys.modules.pop("services", None)
        self.services = importlib.import_module("services")
        self.models = importlib.import_module("models")
        self.payment = self.models.Payment(accountId="1000", amount=1.0, description="Synthetic invoice",
                                           timestamp="2026-12-03T00:00:00Z", paymentType="BankTransfer")

    def test_default_profile_cannot_start_simulated_payment_service(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(RuntimeError, "development-only"):
            self.services.PaymentService(transaction_api_url="http://127.0.0.1:1")
        self.assertEqual(self.calls, [])

    def test_notification_failure_propagates(self):
        with patch.dict(os.environ, {"PROFILE": "dev"}):
            service = self.services.PaymentService(transaction_api_url="http://127.0.0.1:1")
        self.fail = True
        with self.assertRaisesRegex(RuntimeError, "no bank payment submitted"):
            service.process_payment(self.payment)
        self.assertEqual(self.calls[0][1]["timeout"], 30)

    def test_mcp_wrapper_reports_simulation_not_bank_success(self):
        with patch.dict(os.environ, {"PROFILE": "dev"}):
            service = self.services.PaymentService(transaction_api_url="http://127.0.0.1:1")
        node = next(x for x in ast.parse(Path("mcp_tools.py").read_text()).body
                    if isinstance(x, ast.FunctionDef) and x.name == "process_payment")
        node.decorator_list = []
        scope = {"Annotated": Annotated, "Optional": Optional, "Payment": self.models.Payment,
                 "payment_service": service, "logger": logging.getLogger("synthetic")}
        exec(compile(ast.Module(body=[node], type_ignores=[]), "mcp_tools.py", "exec"), scope)
        result = scope["process_payment"]("1000", 1.0, "Synthetic invoice", "2026-12-03T00:00:00Z")
        self.assertEqual(result, {"status": "simulated", "bank_submitted": False})


if __name__ == "__main__":
    unittest.main()
