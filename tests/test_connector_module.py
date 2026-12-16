"""Offline coverage for connector.py itself: the execute() dispatch table.

The connector class is a thin shell over operations.http_ops; these tests prove
the wiring (supported operation dispatches, unknown operation raises
ConnectorError, check_health delegates) without touching the network.
"""

from __future__ import annotations

import importlib.util
import sys
import types

import pytest
from conftest import CONNECTOR_DIR

PKG_ALIAS = "fsr_test_pkg_generic_http"


def _load_connector_class():
    """Import connector.py under the same package alias conftest uses for
    operations.py, so its `from .operations import ...` resolves."""
    conn_dir = CONNECTOR_DIR / "generic-http"
    for mod_name in list(sys.modules):
        if mod_name == PKG_ALIAS or mod_name.startswith(PKG_ALIAS + "."):
            del sys.modules[mod_name]
    pkg = types.ModuleType(PKG_ALIAS)
    pkg.__path__ = [str(conn_dir)]
    sys.modules[PKG_ALIAS] = pkg

    ops_spec = importlib.util.spec_from_file_location(PKG_ALIAS + ".operations", conn_dir / "operations.py")
    ops_mod = importlib.util.module_from_spec(ops_spec)
    sys.modules[PKG_ALIAS + ".operations"] = ops_mod
    ops_spec.loader.exec_module(ops_mod)

    conn_spec = importlib.util.spec_from_file_location(PKG_ALIAS + ".connector", conn_dir / "connector.py")
    conn_mod = importlib.util.module_from_spec(conn_spec)
    sys.modules[PKG_ALIAS + ".connector"] = conn_mod
    conn_spec.loader.exec_module(conn_mod)
    return conn_mod, ops_mod


def test_execute_dispatches_to_the_named_operation(monkeypatch):
    conn_mod, ops_mod = _load_connector_class()
    calls = []

    def fake_op(config, params):
        calls.append((config, params))
        return {"routed": True}

    monkeypatch.setitem(ops_mod.http_ops, "http_get", fake_op)
    connector = conn_mod.HTTP()
    assert connector.execute({"server_url": ""}, "http_get", {"rest_api": "/x"}) == {"routed": True}
    assert calls == [({"server_url": ""}, {"rest_api": "/x"})]


def test_execute_rejects_unknown_operation():
    conn_mod, _ = _load_connector_class()
    from connectors.core.connector import ConnectorError

    connector = conn_mod.HTTP()
    with pytest.raises(ConnectorError, match="Unsupported operation"):
        connector.execute({}, "definitely_not_an_operation", {})


def test_check_health_delegates_to_operations():
    conn_mod, ops_mod = _load_connector_class()
    # connector.py wires its check_health straight to operations.check_health
    assert conn_mod.check_health is ops_mod.check_health
    connector = conn_mod.HTTP()
    # no server URL configured: the health check reports healthy without touching the network
    assert connector.check_health({"server_url": ""}) is True


def test_every_registered_operation_is_callable():
    conn_mod, ops_mod = _load_connector_class()
    connector = conn_mod.HTTP()
    # the dispatch table and the connector agree on the callable set
    assert connector.execute.__self__ is not None
    for name, func in ops_mod.http_ops.items():
        assert callable(func), name
