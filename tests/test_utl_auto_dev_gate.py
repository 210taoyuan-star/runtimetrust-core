import json
import unittest
from pathlib import Path
from rrca_utl.auto_dev_gate import next_task,BRANCH,SEC
class AutoDevGateTests(unittest.TestCase):
    def setUp(self):
        self.q=json.loads((Path(__file__).resolve().parent.parent/"docs/utl01/AUTO_DEV_QUEUE.json").read_text())
    def run_gate(self,**kw):
        return next_task(self.q,**({"branch":BRANCH,"sec_commit":SEC,"regression":"success","browser":"success"}|kw))
    def test_next(self):
        self.q["tasks"][0]["state"]="OPEN"
        self.assertEqual(self.run_gate()["next_task"],"SQLITE-01")
    def test_fail_closed(self):
        for k,v in [("branch","main"),("sec_commit","wrong"),("regression","failure"),("browser","in_progress")]:
            self.assertEqual(self.run_gate(**{k:v})["status"],"STOP")
    def test_dependencies(self):
        self.q["tasks"][0]["state"]="VERIFIED"
        self.assertEqual(self.run_gate()["next_task"],"MULTIUSER-01")
    def test_no_auto_release(self):
        for t in self.q["tasks"]:t["state"]="MANUAL"
        r=self.run_gate();self.assertEqual(r["status"],"NO_AUTOMATIC_TASK");self.assertFalse(r["release_approved"]);self.assertFalse(r["auto_commit"])
    def test_invalid_queue(self):
        self.q["tasks"][0]["depends"]=["missing"]
        self.assertEqual(self.run_gate()["status"],"STOP")
