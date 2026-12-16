import json,os,tempfile,unittest,hashlib
from pathlib import Path
from datetime import datetime,timezone
from recoveryproof.core import *
from recoveryproof.audit import Audit
def event(seq,prev,typ,key,at,payload=None):
 body={"seq":seq,"prev_hash":prev,"type":typ,"at":at,"payload":payload or {"key":key}}
 row={**body,"hash":digest((prev+canon(body)).encode())};return row
def make_fixture(root,skew=False):
 root=Path(root); w=root/"work"; bdir=w/"rt-message-board"; bdir.mkdir(parents=True)
 for repo,clock in [("DependencyProof","2026-12-16T00:33:44-06:00"),("BuildProof","2026-12-16T00:39:34-06:00")]:
  r=w/repo;(r/"examples").mkdir(parents=True)
  (r/"TESTS.txt").write_text("tests pass\n")
  (r/"examples"/("dependency-report.json" if repo=="DependencyProof" else "build-report.json")).write_text("{}\n")
  entries=[]
  for f in ("TESTS.txt","examples/"+("dependency-report.json" if repo=="DependencyProof" else "build-report.json")):
   entries.append(digest((r/f).read_bytes())+"  "+f)
  (r/"MANIFEST.sha256").write_text("\n".join(entries)+"\n")
  t=datetime.fromisoformat(clock).timestamp()
  if skew and repo=="DependencyProof":t+=1000
  os.utime(r/"TESTS.txt",(t,t))
  os.utime(r/"examples"/("dependency-report.json" if repo=="DependencyProof" else "build-report.json"),(t,t))
 # Construct 155 lines, with the same two timestamped source lines.
 lines=[f"fixture line {i}\n" for i in range(1,156)]
 lines[152]="[2026-12-16T00:45:00-06:00] DependencyProof Repo 7 completed.\n"
 lines[154]="[2026-12-16T00:39:47-0600] BuildProof Repo 8 completed.\n"
 (bdir/"LIVE_LOG.md").write_text("".join(lines))
 at1=datetime.fromisoformat("2026-12-16T00:33:56.5-06:00").timestamp()
 at2=datetime.fromisoformat("2026-12-16T00:39:47.4-06:00").timestamp()
 rows=[];prev=ZERO
 for i,(typ,key,at,payload) in enumerate([
  ("POST","dependencyproof-repo7",at1,{"item":{"id":"dep7","key":"dependencyproof-repo7"}}),
  ("SOLVED","dependencyproof-repo7-solve",at1+0.1,{"id":"dep7","key":"dependencyproof-repo7-solve"}),
  ("POST","buildproof-repo8",at2-10,{"item":{"id":"build8","key":"buildproof-repo8"}}),
  ("SOLVED","buildproof-repo8-solve",at2,{"id":"build8","key":"buildproof-repo8-solve"})],1):
  row=event(i,prev,typ,key,at,payload);rows.append(row);prev=row["hash"]
 (bdir/"board.jsonl").write_text("".join(json.dumps(x)+"\n" for x in rows))
 return w
class RecoveryProofTests(unittest.TestCase):
 def test_live_forensic_reconstruction_reconciles(self):
  t=reconstruct(Path.home()/"work"); v=classify_reconciliation(t)
  self.assertTrue(t["corroboration"]["completion_order_corroborated"])
  self.assertEqual(v["reconciliation"],"RECONCILED")
  self.assertEqual(v["classification"],"TIMESTAMP_TRANSCRIPTION_MISMATCH")
  self.assertGreaterEqual(t["board"]["entries"],200)
  self.assertEqual(t["original_line_refs"]["DependencyProof"]["line"],153)
  self.assertEqual(next(x["timestamp_text"] for x in t["log"]["timestamped"] if x["line"]==153),"2026-12-16T00:45:00-06:00")
 def test_live_independent_timeline_order(self):
  t=reconstruct(Path.home()/"work")
  d,b=t["repo_evidence"]
  self.assertLess(d["board_solved"]["seq"],b["board_solved"]["seq"])
  self.assertLess(d["files"][2]["mtime_ns"],b["files"][2]["mtime_ns"])
 def test_uncorroborated_claim_blocks(self):
  t=reconstruct(Path.home()/"work");t["corroboration"]["completion_order_corroborated"]=False
  self.assertEqual(classify_reconciliation(t)["reconciliation"],"BLOCK")
 def test_out_of_order_append_classification_blocks(self):
  t=reconstruct(Path.home()/"work")
  t["corroboration"]["completion_order_corroborated"]=False
  t["corroboration"]["board_sequence_matches_log_order"]=False
  self.assertEqual(classify_reconciliation(t)["classification"],"OUT_OF_ORDER_APPEND_SUSPECTED")
  self.assertEqual(classify_reconciliation(t)["reconciliation"],"BLOCK")
 def test_append_only_checkpoint_preserves_errata(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d);p=Path(d)/"errata.jsonl";append_errata(p,create_erratum(reconstruct(w)),w)
   log=w/"rt-message-board/LIVE_LOG.md"; original=log.read_bytes()
   with log.open("ab") as f:f.write(b"\n[2026-12-16T08:30:00Z] RecoveryProof checkpoint.\n")
   self.assertTrue(log.read_bytes().startswith(original))
   self.assertTrue(verify_errata(p,w)["valid"])
 def test_clock_skew_blocks(self):
  t=reconstruct(Path.home()/"work");t["corroboration"]["clock_skew_suspected"]=True
  v=classify_reconciliation(t)
  self.assertEqual(v["classification"],"CLOCK_SKEW_SUSPECTED");self.assertEqual(v["reconciliation"],"BLOCK")
 def test_multiple_log_inversions_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"log";p.write_text("[2026-01-01T00:03:00Z] a\n[2026-01-01T00:01:00Z] b\n[2026-01-01T00:04:00Z] c\n[2026-01-01T00:02:00Z] d\n")
   self.assertEqual(len(scan_log(p)["inversions"]),2)
 def test_blank_lines_not_reported_as_duplicate_records(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"log";p.write_text("header\n\n\n")
   self.assertEqual(scan_log(p)["duplicate_lines"],[])
 def test_log_duplicate_lines_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"log";p.write_text("same\nsame\n")
   self.assertEqual(len(scan_log(p)["duplicate_lines"]),1)
 def test_board_sequence_gap_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board";a=event(1,ZERO,"MESSAGE","x",1);b=event(3,a["hash"],"MESSAGE","y",2)
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   self.assertFalse(scan_board(p)["valid"]);self.assertTrue(scan_board(p)["gaps"])
 def test_board_fork_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board";a=event(1,ZERO,"MESSAGE","x",1);b=event(2,"f"*64,"MESSAGE","y",2)
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   self.assertFalse(scan_board(p)["valid"])
 def test_board_timestamp_inversion_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board";a=event(1,ZERO,"MESSAGE","x",2);b=event(2,a["hash"],"MESSAGE","y",1)
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   self.assertEqual(len(scan_board(p)["inversions"]),1)
 def test_board_duplicate_post_id_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board";a=event(1,ZERO,"POST","x",1,{"item":{"id":"same"}});b=event(2,a["hash"],"POST","y",2,{"item":{"id":"same"}})
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   self.assertTrue(scan_board(p)["duplicates"])
 def test_fixture_reconstruction_and_errata_roundtrip(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d);t=reconstruct(w);self.assertEqual(classify_reconciliation(t)["reconciliation"],"RECONCILED")
   rec=create_erratum(t);p=Path(d)/"errata.jsonl";append_errata(p,rec,w)
   self.assertTrue(verify_errata(p,w)["valid"])
 def test_forged_errata_record_hash_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d);p=Path(d)/"errata.jsonl";append_errata(p,create_erratum(reconstruct(w)),w)
   r=json.loads(p.read_text());r["verdict"]["cause"]="TAMPERING";p.write_text(json.dumps(r)+"\n")
   self.assertFalse(verify_errata(p,w)["valid"])
 def test_tampered_original_log_prefix_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d);p=Path(d)/"errata.jsonl";append_errata(p,create_erratum(reconstruct(w)),w)
   log=w/"rt-message-board/LIVE_LOG.md";raw=log.read_bytes().replace(b"DependencyProof Repo 7",b"DependencyProof RepoX")
   log.write_bytes(raw)
   self.assertFalse(verify_errata(p,w)["valid"])
 def test_uncorroborated_reconciled_errata_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d,skew=True);t=reconstruct(w);self.assertEqual(classify_reconciliation(t)["reconciliation"],"BLOCK")
   rec=create_erratum(t);rec["verdict"]["reconciliation"]="RECONCILED"
   p=Path(d)/"errata.jsonl";append_errata(p,rec,w)
   self.assertFalse(verify_errata(p,w)["valid"])
 def test_clock_skew_fixture_fails_closed(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d,skew=True);t=reconstruct(w)
   self.assertTrue(t["corroboration"]["clock_skew_suspected"])
   self.assertEqual(classify_reconciliation(t)["reconciliation"],"BLOCK")
 def test_audit_redacts_and_verifies(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl";a=Audit(p);a.append({"event":"test","api_token":"secret-value"})
   self.assertNotIn("secret-value",p.read_text());self.assertTrue(a.verify()["valid"])
 def test_audit_tamper_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl";a=Audit(p);a.append({"decision":"BLOCK"})
   p.write_text(p.read_text().replace('"BLOCK"','"ALLOW"'))
   with self.assertRaises(ValueError):a.verify()
 def test_hash_fuzz_mutations_do_not_verify(self):
  with tempfile.TemporaryDirectory() as d:
   w=make_fixture(d);p=Path(d)/"errata.jsonl";append_errata(p,create_erratum(reconstruct(w)),w)
   raw=p.read_text()
   for i in range(25):
    q=Path(d)/f"fuzz{i}.jsonl";q.write_text(raw.replace("TIMESTAMP_TRANSCRIPTION_MISMATCH","TAMPERED"+str(i)))
    self.assertFalse(verify_errata(q,w)["valid"])
 def test_all_21_upstream_manifests_pass(self):
  w=Path.home()/"work";self.assertEqual(len(REPOS),21)
  self.assertTrue(all(verify_manifest(w/r)["valid"] for r in REPOS))
 def test_history_rewrite_guard_is_false(self):
  t=reconstruct(Path.home()/"work");e=create_erratum(t)
  self.assertFalse(e["preservation"]["history_rewritten"])
if __name__=="__main__":unittest.main(verbosity=2)
