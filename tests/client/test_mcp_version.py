"""`bpc mcp` identifies itself with the installed package version in the initialize handshake."""

import json
import subprocess
import sys
from importlib.metadata import version

import pytest

pytest.importorskip("mcp")

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}


def test_initialize_reports_the_package_version(tmp_path):
    proc = subprocess.run(
        [sys.executable, "-c", "from bpc.mcp_server import main; main()"],
        input=json.dumps(INIT) + "\n",
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    init = next(r for r in replies if r.get("id") == 1)
    info = init["result"]["serverInfo"]
    assert info["name"] == "bulletproof-compliance"
    assert info["version"], "serverInfo.version is empty"
    assert info["version"] == version("bulletproof-compliance")
