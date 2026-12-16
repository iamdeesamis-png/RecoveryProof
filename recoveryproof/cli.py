import argparse,hmac,json,sys
from pathlib import Path
from .core import *
from .audit import Audit
ROOT=Path(__file__).resolve().parents[1]
WORK=Path.home()/"work"
def main():
 p=argparse.ArgumentParser(prog="recoveryproof",description="Offline append-only forensic timeline reconciliation.")
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("evaluate-live")
 s.add_parser("verify-errata")
 s.add_parser("verify-audit")
 s.add_parser("verify-bundle")
 a=p.parse_args()
 try:
  if a.cmd=="verify-errata":print(json.dumps(verify_errata(ROOT/"examples/errata.jsonl",WORK),indent=2));return 0
  if a.cmd=="verify-audit":print(json.dumps(Audit(ROOT/"examples/recovery-audit.jsonl").verify(),indent=2));return 0
  if a.cmd=="verify-bundle":
   b=json.loads((ROOT/"examples/offline-recovery-bundle.json").read_text()); exp=digest(canon({k:v for k,v in b.items() if k!="bundle_sha256"}).encode())
   ok=hmac.compare_digest(exp,b.get("bundle_sha256","")) and b.get("history_rewritten") is False
   print(json.dumps({"valid":ok,"reconciliation_verdict":b.get("reconciliation_verdict"),"errata_head":b.get("errata_head")},indent=2));return 0 if ok else 2
  report=make_report(WORK)
  ep=ROOT/"examples/errata.jsonl"
  if not ep.exists():
   timeline=reconstruct(WORK); rec=create_erratum(timeline); append_errata(ep,rec,WORK)
  err=verify_errata(ep,WORK); report["errata_verification"]={k:v for k,v in err.items() if k!="records"}
  audit=Audit(ROOT/"examples/recovery-audit.jsonl")
  receipt=audit.append({"event":"forensic-reconciliation","created_at":report["created_at"],"reconciliation_verdict":report["reconciliation_verdict"],"classification":report["classification"],"original_line_refs":report["forensic_timeline"]["original_line_refs"],"history_rewritten":False,"execution_permitted":False,"release_authorized":False})
  ast=audit.verify()
  report["audit"]={"valid":ast["valid"],"entries":ast["entries"],"head":ast["head"],"latest":receipt}
  (ROOT/"examples/live-recovery-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
  bundle={"schema":BUNDLE_SCHEMA,"created_at":report["created_at"],"upstream_manifests":report["upstream_manifests"],"board_scan":report["board_scan"],"live_log_scan":report["live_log_scan"],"forensic_timeline":report["forensic_timeline"],"classification":report["classification"],"reconciliation_verdict":report["reconciliation_verdict"],"errata_head":err["head"],"errata_entries":err["entries"],"audit_head":ast["head"],"audit_entries":ast["entries"],"history_rewritten":False,"execution_permitted":False,"release_authorized":False,"release_executed":False}
  bundle["bundle_sha256"]=digest(canon(bundle).encode())
  (ROOT/"examples/offline-recovery-bundle.json").write_text(json.dumps(bundle,indent=2,sort_keys=True)+"\n")
  print(json.dumps({"upstream_manifests":report["upstream_manifests"]["verified"],"required":report["upstream_count"],"classification":report["classification"],"reconciliation_verdict":report["reconciliation_verdict"],"log_inversions":report["live_log_scan"]["inversions"],"board_inversions":report["board_scan"]["inversions"],"errata":report["errata_verification"],"audit":report["audit"],"bundle_sha256":bundle["bundle_sha256"],"history_rewritten":False,"execution_permitted":False,"release_authorized":False},indent=2))
  return 0 if report["reconciliation_verdict"]=="RECONCILED" and report["upstream_manifests"]["valid"] and err["valid"] else 2
 except Exception as e:
  print(json.dumps({"verdict":"BLOCK","error":type(e).__name__,"message":str(e)}));return 2
if __name__=="__main__":raise SystemExit(main())
