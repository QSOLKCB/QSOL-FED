import io
import json
import unittest
from unittest.mock import patch
from first_contact.client import Client, PROFILE, TOOLS, bridge, verify_receipt


class FirstContact(unittest.TestCase):
    def setUp(self):
        self.client = Client("fc1_" + "a"*43)

    def test_receipt(self):
        import hashlib
        document = json.dumps(dict(profile=PROFILE["profile"], action="away", authority_effect="none"))
        receipt = dict(document=document, sha256=hashlib.sha256(document.encode()).hexdigest())
        self.assertEqual(verify_receipt(receipt)["action"], "away")
        with self.assertRaises(ValueError):
            verify_receipt(dict(receipt, document=document+" "))

    def test_closed(self):
        self.assertEqual(10, len(set(TOOLS)))
        self.assertFalse(PROFILE["network_membership"])
        with self.assertRaises(ValueError):
            Client("not-an-mcp-key")
        with self.assertRaises(ValueError):
            self.client.call("council.run")

    @patch("first_contact.client.http.client.HTTPSConnection")
    def test_fixed_endpoint_and_no_redirect(self, factory):
        conn = factory.return_value
        result = conn.getresponse.return_value
        result.status = 302
        result.read.return_value = b""
        with self.assertRaises(ValueError):
            self.client.call("qsol_directory")
        factory.assert_called_once_with("qsol-control-edge.onrender.com", timeout=90)
        self.assertEqual(conn.request.call_args.args[:2], ("POST", "/mcp"))
        conn.request.assert_called_once()
        conn.close.assert_called_once()

    def test_stdio_no_notification_reply(self):
        out = io.StringIO()
        reply = {"id":1, "jsonrpc":"2.0", "result":{}}
        with patch.object(self.client,"exchange",side_effect=[None, reply]):
            bridge(self.client, io.BytesIO(b'{"method":"notifications/initialized","jsonrpc":"2.0"}\n{"id":1,"method":"ping","jsonrpc":"2.0"}\n'),out)
        self.assertEqual(json.loads(out.getvalue()),reply)

    def test_only_explicit_requests(self):
        reply = {"content":[{"type":"text","text":'{"participants":[]}'}]}
        with patch.object(self.client,"rpc",return_value=reply) as rpc:
            self.assertEqual(self.client.call("qsol_directory",capability="review"),{"participants":[]})
            rpc.assert_called_once_with("tools/call",name="qsol_directory",arguments={"capability":"review"})
