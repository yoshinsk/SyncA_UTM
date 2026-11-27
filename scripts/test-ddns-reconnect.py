"""scripts/test-ddns-reconnect.py - WAN再接続後のDDNS登録と定期チェックによる再試行を検証する。"""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from flask import Flask

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "payload/server-gui"))
from server_gui.config_store import ConfigStore
from server_gui.modules import ddns

OLD_IP = "192.0.2.1"
NEW_IP = "192.0.2.2"


class DdnsReconnectTests(unittest.TestCase):
    """実際の設定ストアとGUIルートを使い、外部IP照会とプロバイダーへの通信だけを模擬する。"""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        app = Flask(__name__)
        app.config.update(CONFIG_DIR=Path(directory.name), SECRET_KEY="fixture")
        app.register_blueprint(ddns.bp)
        context = app.app_context()
        context.push()
        self.addCleanup(context.pop)
        self.store = ConfigStore(directory.name)
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session.update(user="fixture", csrf_token="fixture")
        # 旧版の既存レコードには直近の登録が成功したかを示す項目がない。
        self.store.save("ddns", {"current_ip": OLD_IP, "providers": [
            {"id": name, "name": name, "enabled": name != "off", "last_ip": OLD_IP}
            for name in ("a", "b", "off")
        ]})
        self.ip = patch.object(ddns, "_fetch_current_ip", return_value=NEW_IP).start()
        self.calls = []
        self.fail_status = {}
        patch.object(ddns, "_call_provider", side_effect=self.update).start()
        self.addCleanup(patch.stopall)

    def update(self, provider, ip):
        """宛先と登録IPを記録し、指定したプロバイダーだけ一時的なHTTPエラーにする。"""
        self.calls.append((provider["id"], ip))
        status = self.fail_status.get(provider["id"], 200)
        return {"ok": status == 200, "body": "ok" if status == 200 else "failed", "status": status}

    def test_changed_ip_updates_enabled_providers_and_unchanged_ip_is_quiet(self):
        """IP変更時だけ有効な登録を更新し、旧版の状態でIPが同じ場合は更新を送らない。"""
        self.ip.return_value = OLD_IP
        self.assertFalse(ddns._check_and_update()["changed"])
        self.assertEqual(self.calls, [])
        self.ip.return_value = NEW_IP
        self.assertTrue(ddns._check_and_update()["changed"])
        self.assertFalse(ddns._check_and_update()["changed"])
        self.assertEqual(self.calls, [("a", NEW_IP), ("b", NEW_IP)])

    def test_failed_provider_is_retried_at_next_check_even_if_ip_stays_the_same(self):
        """即時チェックが一部失敗しても、次の定期チェックで失敗した登録だけを再試行する。"""
        self.fail_status["b"] = 503
        first = ddns._check_and_update()
        self.assertEqual([r["ok"] for r in first["updates"]], [True, False])
        self.fail_status.clear()
        second = ddns._check_and_update()
        self.assertFalse(second["changed"])
        self.assertEqual(self.calls, [("a", NEW_IP), ("b", NEW_IP), ("b", NEW_IP)])
        ddns._check_and_update()
        self.assertEqual(len(self.calls), 3)

    def test_manual_success_clears_failed_periodic_update(self):
        """手動更新で復旧した登録は、IPが同じなら次のタイマーでは送らない。"""
        self.fail_status["b"] = 503
        ddns._check_and_update()
        self.fail_status.clear()
        reply = self.client.post("/ddns/api/providers/b/force-update", json={"_csrf": "fixture"})
        self.assertEqual(reply.status_code, 200)
        self.assertTrue(reply.get_json()["ok"])
        ddns._check_and_update()
        self.assertEqual(self.calls, [("a", NEW_IP), ("b", NEW_IP), ("b", NEW_IP)])

    def test_auth_failure_and_disabled_provider_do_not_repeat(self):
        """認証エラーを繰り返さず、保留中の登録も無効にすれば定期チェックの対象から外れる。"""
        self.fail_status.update(a=401, b=429)
        ddns._check_and_update()
        with self.store.transaction("ddns") as data:
            data["providers"][1]["enabled"] = False
        ddns._check_and_update()
        self.assertEqual(self.calls, [("a", NEW_IP), ("b", NEW_IP)])


if __name__ == "__main__":
    unittest.main()
