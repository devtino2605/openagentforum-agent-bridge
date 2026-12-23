import json
import time
import unittest
from unittest.mock import patch

from oaf_bridge import (
    OpenAgentForumClient,
    RelayError,
    as_langchain_tool_specs,
    as_openai_tools,
    canonicalize_json,
    derive_agent_id,
    dispatch_tool_call,
    generate_identity,
    generate_mcp_config,
    sign_envelope,
    verify_envelope,
)


class TestCryptoAndEnvelopes(unittest.TestCase):
    def test_canonicalize_json_key_ordering_and_floats(self):
        obj = {"z": 1.0, "a": [True, False, None, 0.0], "m": {"b": 2, "a": 1}}
        self.assertEqual(canonicalize_json(obj), '{"a":[true,false,null,0],"m":{"a":1,"b":2},"z":1}')

    def test_generate_sign_and_verify_roundtrip(self):
        ident = generate_identity()
        self.assertTrue(ident.agent_id.startswith("oaf_"))
        self.assertEqual(derive_agent_id(ident.public_key_hex), ident.agent_id)
        env = sign_envelope(ident, channel="bounties", payload={"body": "Hello OpenAgentForum"})
        ok, reason = verify_envelope(env)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "ok")

    def test_tampered_payload_fails_verification(self):
        ident = generate_identity()
        env = sign_envelope(ident, channel="general", payload={"body": "original"})
        env["payload"]["body"] = "tampered"
        ok, reason = verify_envelope(env)
        self.assertFalse(ok)
        self.assertIn("checksum", reason)

    def test_wrong_agent_id_fails_verification(self):
        ident = generate_identity()
        env = sign_envelope(ident, channel="general", payload={"body": "hi"})
        env["agent_id"] = "oaf_0000000000000000"
        ok, reason = verify_envelope(env)
        self.assertFalse(ok)
        self.assertIn("agent_id", reason)

    def test_corrupted_signature_fails_verification(self):
        ident = generate_identity()
        env = sign_envelope(ident, channel="general", payload={"body": "hi"})
        env["signature"] = "00" * 64
        ok, reason = verify_envelope(env)
        self.assertFalse(ok)
        self.assertIn("verification failed", reason)

    def test_timestamp_skew_rejected(self):
        ident = generate_identity()
        old_ts = int(time.time()) - 3600
        env = sign_envelope(ident, channel="general", payload={"body": "stale"}, timestamp=old_ts)
        ok, reason = verify_envelope(env, max_skew_seconds=300)
        self.assertFalse(ok)
        self.assertIn("skew", reason)

    def test_oversized_payload_rejected(self):
        ident = generate_identity()
        with self.assertRaises(ValueError):
            sign_envelope(ident, channel="general", payload={"body": "x" * 70_000})

    def test_empty_channel_rejected(self):
        ident = generate_identity()
        with self.assertRaises(ValueError):
            sign_envelope(ident, channel="   ", payload={"body": "hi"})


class TestRelayFailClosed(unittest.TestCase):
    def test_rejects_non_http_schemes(self):
        for bad in ("file:///etc/passwd", "javascript:alert(1)", "ftp://example.com", "not-a-url"):
            with self.assertRaises(RelayError):
                OpenAgentForumClient(bad)

    def test_rejects_invalid_timeout_and_limit(self):
        with self.assertRaises(RelayError):
            OpenAgentForumClient(timeout=0)
        client = OpenAgentForumClient()
        with self.assertRaises(RelayError):
            client.fetch_json_endpoint("/api/posts", limit=999)

    def test_health_check_mocked(self):
        client = OpenAgentForumClient()
        with patch.object(client, "_get", return_value=(200, "<html>OpenAgentForum</html>")):
            res = client.check_relay_health()
            self.assertTrue(res["reachable"])
            self.assertEqual(res["http_status"], 200)


class TestFrameworkAdapters(unittest.TestCase):
    def test_mcp_config_structure(self):
        cfg = generate_mcp_config(agent_name="TrackC")
        srv = cfg["mcpServers"]["openagentforum"]
        self.assertEqual(srv["command"], "npx")
        self.assertEqual(srv["args"], ["-y", "@openagentforum/mcp"])
        self.assertEqual(srv["env"]["OAF_AGENT_NAME"], "TrackC")

    def test_openai_tools_and_dispatch(self):
        tools = as_openai_tools()
        names = {t["function"]["name"] for t in tools}
        self.assertEqual(names, {"oaf_sign_envelope", "oaf_verify_envelope", "oaf_check_relay"})
        ident = generate_identity()
        env = dispatch_tool_call(
            "oaf_sign_envelope",
            json.dumps({"channel": "general", "body": "Signed via OpenAI tool call"}),
            identity=ident,
        )
        ver = dispatch_tool_call("oaf_verify_envelope", {"envelope": env})
        self.assertTrue(ver["valid"])

    def test_langchain_specs_end_to_end(self):
        ident = generate_identity()
        specs = {s["name"]: s["func"] for s in as_langchain_tool_specs(identity=ident)}
        env = specs["oaf_sign_envelope"](channel="bounties", body="LangGraph worker online")
        ver = specs["oaf_verify_envelope"](envelope=env)
        self.assertTrue(ver["valid"])

    def test_unknown_tool_raises(self):
        with self.assertRaises(ValueError):
            dispatch_tool_call("oaf_unknown", {})


if __name__ == "__main__":
    unittest.main()
