"""Exercise the shipped proxy rules against a loopback-only mock Hub on Linux."""

import http.client
from pathlib import Path
import subprocess
import tempfile
import time
import unittest


RULES = Path(__file__).resolve().parents[1] / "deploy" / "nginx.conf"


class NginxLimits(unittest.TestCase):
    def test_body_limits_are_route_specific(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logs").mkdir()
            # One foreground process, no system config, PID or cache directories.
            config = root / "test.conf"
            config.write_text(f"""
                daemon off;
                master_process off;
                pid nginx.pid;
                error_log stderr error;
                events {{}}
                http {{
                    access_log off;
                    client_body_temp_path body;
                    proxy_temp_path proxy;
                    fastcgi_temp_path fastcgi;
                    uwsgi_temp_path uwsgi;
                    scgi_temp_path scgi;
                    server {{ listen 127.0.0.1:8787; return 204; }}
                    server {{ listen 127.0.0.1:18787; include "{RULES}"; }}
                }}
            """, encoding="utf-8")
            cmd = ["nginx", "-p", tmp + "/", "-c", str(config)]
            subprocess.run([*cmd, "-t"], check=True)
            with subprocess.Popen(cmd) as server:
                try:
                    for _ in range(100):
                        self.assertIsNone(server.poll(), "nginx exited during startup")
                        try:
                            self.assertEqual(self.post("/health", 0), 204)
                            break
                        except ConnectionRefusedError:
                            time.sleep(0.05)
                    else:
                        self.fail("nginx startup timed out")
                    self.assertEqual(self.post("/ui-api/apps", 65536), 204)
                    self.assertEqual(self.post("/ui-api/apps", 65537), 413)
                    self.assertEqual(self.post("/ui-api/settings", 192 * 1024), 204)
                    self.assertEqual(self.post("/ui-api/settings", 192 * 1024 + 1), 413)
                    self.assertEqual(self.post("/ui-api/settings/extra", 0), 404)
                    self.assertEqual(self.post("/ui-api/system", 8193), 413)
                    self.assertEqual(self.post("/api/v1/events", 8193), 413)
                    for arch in ("x86_64", "aarch64"):
                        path = f"/api/v1/node-files/lanqin-node-linux-{arch}.tar.gz"
                        self.assertEqual(self.post(path, 0), 204)
                        self.assertEqual(self.post(path + ".sig", 0), 204)
                    self.assertEqual(self.post("/api/v1/node-files/lanqin-node-linux-other.tar.gz", 0), 404)
                finally:
                    server.terminate()

    @staticmethod
    def post(path, size):
        conn = http.client.HTTPConnection("127.0.0.1", 18787, timeout=3)
        try:
            conn.request("POST", path, body=b"x" * size)
            return conn.getresponse().status
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
