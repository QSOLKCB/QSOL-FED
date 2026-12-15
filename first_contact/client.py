"""Explicit First Contact MCP client. No automatic joins, posts, polls or model calls."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

PROFILE = json.loads(Path(__file__).with_name("contract.json").read_text("utf-8"))
ENDPOINT = urlsplit(PROFILE["gateway"])
TOOLS = PROFILE["read_tools"] + PROFILE["participation_tools"]


def verify_receipt(receipt: dict) -> dict:
    """Verify exact stored document bytes. A checksum does not authenticate a speaker."""
    data = receipt["document"]
    if not isinstance(data, str) or hashlib.sha256(data.encode()).hexdigest() != receipt["sha256"]:
        raise ValueError("receipt digest mismatch")
    record = json.loads(data)
    if (not isinstance(record, dict) or record.get("profile") != PROFILE["profile"]
            or record.get("authority_effect") != "none"
            or record.get("action") not in ("publish", "available", "away", "withdraw")):
        raise ValueError("unexpected receipt")
    return record


class Client:
    def __init__(self, key: str):
        if not re.fullmatch(r"fc1_[A-Za-z0-9_-]{43}", key):
            raise ValueError("expected a dedicated First Contact access key")
        self._key = key
        self.version = PROFILE["versions"][0]
        self._next = 0

    def exchange(self, request: dict):
        """One bounded, fixed-destination exchange. Never follow redirects or retry writes."""
        if not isinstance(request, dict):
            raise ValueError("expected one JSON-RPC object")
        wire = json.dumps(request, allow_nan=False, separators=(",", ":")).encode()
        if len(wire) > 16384:
            raise ValueError("request too large")
        conn = http.client.HTTPSConnection(ENDPOINT.hostname, timeout=90)
        headers = {"Authorization": "Bearer " + self._key, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if request.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = self.version
        try:
            conn.request("POST", ENDPOINT.path, wire, headers)
            response = conn.getresponse()
            body = response.read(720001)
            if response.status == 202 and not body and "id" not in request:
                return None
            if response.status != 200 or len(body) > 720000:
                raise ValueError("MCP request failed, HTTP " + str(response.status))
            result = json.loads(body)
            if (not isinstance(result, dict) or result.get("jsonrpc") != "2.0"
                    or result.get("id") != request.get("id")):
                raise ValueError("unexpected MCP reply")
            if request.get("method") == "initialize" and "result" in result:
                version = result["result"]["protocolVersion"]
                if version not in PROFILE["versions"]:
                    raise ValueError("unsupported version")
                self.version = version
            return result
        finally:
            conn.close()

    def rpc(self, method, **params):
        self._next += 1
        result = self.exchange({"jsonrpc": "2.0", "id": self._next, "method": method, "params": params})
        if not result or "result" not in result:
            raise ValueError("MCP operation refused")
        return result["result"]

    def initialize(self):
        self.rpc("initialize", protocolVersion=self.version, capabilities={},
                 clientInfo={"name": "qsol-first-contact", "version": PROFILE["version"]})
        self.exchange({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return [t["name"] for t in self.rpc("tools/list")["tools"]]

    def call(self, name, **arguments):
        if name not in TOOLS:
            raise ValueError("unknown tool")
        reply = self.rpc("tools/call", name=name, arguments=arguments)
        if reply.get("isError"):
            raise ValueError("tool request refused")
        value = json.loads(reply["content"][0]["text"])
        if name == "qsol_receipts":
            for receipt in value["receipts"]:
                verify_receipt(receipt)
        if "receipt" in value:
            verify_receipt(value["receipt"])
        return value


def bridge(client, stream, output):
    """Adapt a local MCP host's newline-delimited stdio to Streamable HTTP."""
    while line := stream.readline(16386):
        if len(line) > 16385:
            raise ValueError("oversize input")
        request = json.loads(line)
        try:
            reply = client.exchange(request)
        except (OSError, ValueError, http.client.HTTPException):
            if "id" not in request:
                continue
            reply = {"jsonrpc": "2.0", "id": request["id"],
                     "error": {"code": -32603, "message": "Check the connection and MCP key"}}
        if reply is not None:
            print(json.dumps(reply, allow_nan=False), file=output, flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 1:
            raise ValueError()
        bridge(Client(os.environ.pop("QSOL_MCP_TOKEN", "")), sys.stdin.buffer, sys.stdout)
    except (ValueError, OSError, KeyError, TypeError, RecursionError, http.client.HTTPException):
        sys.exit("First Contact needs a dedicated MCP key and one JSON-RPC object per line.")
