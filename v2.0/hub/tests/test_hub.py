"""Self-tests for HCAT Hub parsers and analysis. Run: python3 -m unittest discover -s tests
All sample lines are SYNTHETIC (documentation address ranges)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from hcat_hub.parsers import parse_text  # noqa: E402

SAMPLES = {
    "nfdump": ("f.csv", "ts,te,td,sa,da,sp,dp,pr,ibyt,ipkt\n2026-11-03 22:10:00,2026-11-03 22:11:00,60,10.0.0.5,198.51.100.7,50000,443,TCP,1200,4\n", "flows"),
    "zeek": ("conn.log", "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\n1793743800.0\tC1\t10.0.0.5\t50000\t198.51.100.7\t443\ttcp\t100\t200\n", "flows"),
    "fortigate": ("fg.log", 'date=2026-11-03 time=22:10:00 devname="fw" logid="0000000013" srcip=10.0.0.5 srcport=50000 dstip=198.51.100.7 dstport=443 proto=6 sentbyte=100 rcvdbyte=200 action="accept"\n', "flows"),
    "asa": ("asa.log", "<134>Nov  3 22:10:01 fw %ASA-6-302014: Teardown TCP connection 1 for outside:203.0.113.50/40000 to inside:10.0.0.5/8080 duration 0:00:05 bytes 4000 TCP FINs\n", "flows"),
    "squid": ("access.log", "1793743800.123    120 10.0.0.5 TCP_MISS/200 5120 GET http://upd.example/a.sh - HIER_DIRECT/198.51.100.7 text/plain\n", "http"),
    "suricata": ("eve.json", json.dumps({"timestamp": "2026-11-03T22:10:00+0000", "event_type": "alert", "src_ip": "203.0.113.50", "dest_ip": "10.0.0.5", "dest_port": 80, "alert": {"signature": "TEST", "severity": 1}}) + "\n", "alerts"),
    "ecs-flow": ("es.jsonl", json.dumps({"@timestamp": "2026-11-03T22:10:00Z", "source": {"ip": "10.0.0.5", "port": 5}, "destination": {"ip": "198.51.100.7", "port": 443}, "network": {"bytes": 99, "transport": "tcp"}}) + "\n", "flows"),
    "ecs-winlog": ("es2.jsonl", json.dumps({"@timestamp": "2026-11-03T22:10:00Z", "winlog": {"event_id": 4624, "computer_name": "dc01", "channel": "Security",
                                             "event_data": {"TargetUserName": "svc", "LogonType": "3", "IpAddress": "10.0.0.5"}}}) + "\n", "events"),
}


class Parsers(unittest.TestCase):
    def test_formats(self):
        for name, (fn, text, table) in SAMPLES.items():
            k, it = parse_text(fn, text)
            rows = list(it)
            self.assertTrue(rows, "%s: no records (detected %s)" % (name, k))
            self.assertEqual(rows[0][0], table, name)
            self.assertTrue(rows[0][1].get("ts", "").startswith("2026-11-03"), "%s: bad time %r" % (name, rows[0][1].get("ts")))


class Deployment(unittest.TestCase):
    def test_targets_bundle_bootstrap(self):
        import zipfile, io
        from hcat_hub.store import Store
        from hcat_hub import deploy
        tmp = tempfile.mkdtemp()
        try:
            s = Store(os.path.join(tmp, "case"))
            tf = os.path.join(tmp, "t.csv")
            with open(tf, "w") as fh:
                fh.write("name,address,os,user,port,zone\nweb01,10.0.0.5,linux,root,22,dmz\nbad;name,1.2.3.4,linux,root,22,x\nwin01,,windows,,,core\n")
            self.assertEqual(deploy.import_targets(s, tf, log=lambda m: None), 2)
            cov = deploy.coverage(s)
            self.assertEqual({r["target"] for r in cov}, {"web01", "win01"})
            z = zipfile.ZipFile(io.BytesIO(deploy.bundle(s, "https://hub.example:8765", "tok", True)))
            conf = z.read("HCAT-collect/hcat-hub.conf").decode()
            self.assertIn("HUB_URL=https://hub.example:8765/api/upload", conf)
            self.assertIn("HUB_TOKEN=tok", conf)
            self.assertIn("HCAT-collect/hca-linux.sh", z.namelist())
            b = deploy.bootstrap_linux("https://hub.example:8765", "tok", True, 7)
            self.assertIn("sha256sum -c", b)
            self.assertIn("Bearer %s", b)
            self.assertIn("-k -K -", b)
            w = deploy.bootstrap_windows("https://hub.example:8765", "tok", False, 7, True)
            self.assertIn("Get-FileHash", w)
            self.assertIn("-CollectSamples", w)
        finally:
            shutil.rmtree(tmp)


class EndToEnd(unittest.TestCase):
    def test_synthetic_case(self):
        tmp = tempfile.mkdtemp()
        try:
            syn, case = os.path.join(tmp, "syn"), os.path.join(tmp, "case")
            subprocess.check_call([sys.executable, os.path.join(HERE, "make_synthetic_case.py"), syn], stdout=subprocess.DEVNULL)
            subprocess.check_call([sys.executable, os.path.join(os.path.dirname(HERE), "hcat-hub.py"), "all", case, syn, "--iocs", os.path.join(syn, "iocs.csv")], stdout=subprocess.DEVNULL)
            A = json.load(open(os.path.join(case, "reports", "analysis.json")))
            self.assertEqual(A["patient_zero"], "web01")
            self.assertEqual(A["summary"]["compromised"], 3)
            self.assertIn("Tomcat", A["probable_initial_access"]["what"])
            order = {t["host"]: t["parent"] for t in A["infection"]}
            self.assertEqual(order["app01"], "web01")
            self.assertEqual(order["db01"], "app01")
            self.assertEqual(A["users"][0]["user"], "svc_deploy")
            self.assertTrue(A["network"]["beacons"] and A["network"]["exfil"])
            for f in ("case-report.html", "case-report.pdf", "movement.csv", "timeline.csv", "graph-network.svg"):
                self.assertTrue(os.path.getsize(os.path.join(case, "reports", f)) > 200, f)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
