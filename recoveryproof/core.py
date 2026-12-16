from __future__ import annotations
import hashlib,hmac,json,re
from datetime import datetime,timezone,timedelta
from pathlib import Path
API="1.0"; ERRATA_SCHEMA="RecoveryErrata/1"; REPORT_SCHEMA="RecoveryReport/1"; BUNDLE_SCHEMA="RecoveryBundle/1"; ZERO="0"*64
REPOS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof","TrustAnchorProof","WitnessProof","ContinuityProof")
HEX=re.compile(r"^[0-9a-f]{64}$")
STAMP=re.compile(r"^\[(\d{4}-\d\d-\d\dT[^\]]+)\]")
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest(b): return hashlib.sha256(b).hexdigest()
def filehash(p): return digest(Path(p).read_bytes())
def dt(s):
 if not isinstance(s,str): raise ValueError("timestamp must be ISO-8601 string")
 x=datetime.fromisoformat(s.replace("Z","+00:00"))
 if x.tzinfo is None: raise ValueError("timestamp timezone required")
 return x.astimezone(timezone.utc)
def utc(ts): return datetime.fromtimestamp(ts,timezone.utc).isoformat().replace("+00:00","Z")
def parse_stamp(line):
 m=STAMP.match(line)
 if not m:return None
 try:return dt(m.group(1))
 except Exception:return "INVALID"
def verify_manifest(root):
 root=Path(root); mf=root/"MANIFEST.sha256"; errors=[]; entries=[]
 if not mf.is_file(): return {"valid":False,"errors":["MANIFEST.sha256 missing"],"entries":[],"manifest_sha256":None}
 seen=set()
 for no,line in enumerate(mf.read_text().splitlines(),1):
  if not line.strip(): continue
  m=re.fullmatch(r"([0-9a-fA-F]{64})  (.+)",line)
  if not m: errors.append(f"line {no}: malformed entry"); continue
  expected,rel=m.group(1).lower(),m.group(2)
  if rel in seen: errors.append(f"line {no}: duplicate {rel}"); continue
  seen.add(rel); p=root/rel
  try:
   q=p.resolve(strict=True)
   if root.resolve() not in q.parents or not q.is_file(): raise ValueError("unsafe or non-file path")
   actual=filehash(q); ok=hmac.compare_digest(expected,actual)
   entries.append({"path":rel,"expected":expected,"actual":actual,"valid":ok})
   if not ok: errors.append(f"DRIFT {rel} expected={expected} actual={actual}")
  except Exception as e: errors.append(f"MISSING/INVALID {rel}: {e}")
 return {"valid":not errors and bool(entries),"errors":errors,"entries":entries,"manifest_sha256":filehash(mf)}
def scan_board(path):
 path=Path(path); errors=[]; inversions=[]; duplicates=[]; gaps=[]; rows=[]; prev=ZERO; seen_hash=set(); seen_ids=set(); last=None
 if not path.is_file(): return {"valid":False,"entries":0,"head":ZERO,"errors":["board.jsonl missing"],"inversions":[],"duplicates":[],"gaps":[],"rows":[]}
 for no,line in enumerate(path.read_text().splitlines(),1):
  if not line.strip(): continue
  try:r=json.loads(line)
  except Exception: errors.append(f"line {no}: invalid JSON"); continue
  body={k:v for k,v in r.items() if k!="hash"}; expected=digest((prev+canon(body)).encode()); h=r.get("hash")
  if r.get("seq")!=len(rows)+1: gaps.append({"line":no,"seq":r.get("seq"),"expected":len(rows)+1})
  if r.get("prev_hash")!=prev: errors.append(f"previous hash fork/gap line {no}")
  if not isinstance(h,str) or not hmac.compare_digest(h,expected): errors.append(f"event hash mismatch line {no}")
  if h in seen_hash: duplicates.append({"line":no,"hash":h})
  seen_hash.add(h)
  at=r.get("at")
  if not isinstance(at,(int,float)): errors.append(f"missing timestamp line {no}")
  elif last is not None and at<last[1]: inversions.append({"line":no,"previous_line":last[0],"previous_at":last[1],"at":at})
  else:last=(no,at)
  if r.get("type")=="POST":
   iid=(r.get("payload",{}).get("item") or {}).get("id")
   if iid in seen_ids: duplicates.append({"line":no,"item_id":iid})
   if iid:seen_ids.add(iid)
  rows.append(r); prev=h if isinstance(h,str) else prev
 if gaps: errors.append("board sequence gap(s)")
 if duplicates: errors.append("duplicate board hash or POST item ID")
 if inversions: errors.append("board timestamp inversion(s)")
 return {"valid":not errors,"entries":len(rows),"head":prev,"errors":errors,"inversions":inversions,"duplicates":duplicates,"gaps":gaps,"rows":rows}
def scan_log(path):
 p=Path(path); raw=p.read_bytes(); lines=raw.splitlines(keepends=True); stamps=[]; inversions=[]; invalid=[]; seen={}; duplicates=[]
 for i,b in enumerate(lines,1):
  line=b.decode("utf-8",errors="replace").rstrip("\r\n"); t=parse_stamp(line)
  if t=="INVALID": invalid.append(i)
  elif t is not None:
   if stamps and t<stamps[-1]["time"]: inversions.append({"line":i,"previous_line":stamps[-1]["line"],"at":t.isoformat(),"previous_at":stamps[-1]["time"].isoformat()})
   stamps.append({"line":i,"time":t,"timestamp_text":STAMP.match(line).group(1),"line_sha256":digest(b),"raw_bytes":len(b)})
  h=digest(b)
  if b.strip():
   if h in seen: duplicates.append({"line":i,"first_line":seen[h],"line_sha256":h})
   else:seen[h]=i
 return {"valid":not invalid and not inversions,"sha256":digest(raw),"bytes":len(raw),"lines":len(lines),"timestamped":stamps,"inversions":inversions,"invalid_timestamp_lines":invalid,"duplicate_lines":duplicates,"raw":raw,"line_bytes":lines}
def _evidence_times(path):
 try: obj=json.loads(Path(path).read_text(encoding="utf-8"))
 except Exception:return []
 out=[]
 def walk(x,where=""):
  if isinstance(x,dict):
   for k,v in x.items():
    q=where+"."+str(k) if where else str(k)
    if any(z in str(k).lower() for z in ("time","date","created","generated","timestamp")) and isinstance(v,(str,int,float)):
     out.append({"field":q,"value":v})
    elif isinstance(v,(dict,list)):walk(v,q)
  elif isinstance(x,list):
   for i,v in enumerate(x):walk(v,where+"["+str(i)+"]")
 walk(obj);return out
def _find_board_event(board,key,event_type):
 for r in board["rows"]:
  if r.get("type")!=event_type: continue
  p=r.get("payload",{})
  if p.get("key")==key or p.get("key")==key+"-solve": return r
  item=p.get("item",{})
  if item.get("key")==key:return r
 return None
def _line_ref(log,line_no):
 b=log["line_bytes"][line_no-1]
 return {"line":line_no,"line_sha256":digest(b),"raw_bytes":len(b)}
def reconstruct(work):
 work=Path(work); board=scan_board(work/"rt-message-board/board.jsonl"); log=scan_log(work/"rt-message-board/LIVE_LOG.md")
 evidence=[]
 for repo in ("DependencyProof","BuildProof"):
  root=work/repo; m=verify_manifest(root)
  files=[]
  for rel in ("examples/dependency-report.json","examples/build-report.json","TESTS.txt","MANIFEST.sha256"):
   p=root/rel
   if p.is_file():
    st=p.stat(); files.append({"path":rel,"mtime_ns":st.st_mtime_ns,"mtime_utc":utc(st.st_mtime),"sha256":filehash(p),"evidence_timestamps":_evidence_times(p) if p.suffix==".json" else []})
  key="dependencyproof-repo7" if repo=="DependencyProof" else "buildproof-repo8"
  post=_find_board_event(board,key,"POST"); solved=_find_board_event(board,key,"SOLVED")
  evidence.append({"repository":repo,"manifest_valid":m["valid"],"manifest_sha256":m["manifest_sha256"],"files":files,"board_post":{"seq":post["seq"],"at":utc(post["at"]),"hash":post["hash"]} if post else None,"board_solved":{"seq":solved["seq"],"at":utc(solved["at"]),"hash":solved["hash"]} if solved else None})
 refs={"DependencyProof":_line_ref(log,153),"BuildProof":_line_ref(log,155)}
 d=next(x for x in evidence if x["repository"]=="DependencyProof"); b=next(x for x in evidence if x["repository"]=="BuildProof")
 dsol=dt(d["board_solved"]["at"]) if d["board_solved"] else None; bsol=dt(b["board_solved"]["at"]) if b["board_solved"] else None
 dtests=next((x for x in d["files"] if x["path"]=="TESTS.txt"),None); btests=next((x for x in b["files"] if x["path"]=="TESTS.txt"),None)
 line153=log["timestamped"]
 byline={x["line"]:x["time"] for x in line153}
 skew7=abs((dsol-dt(utc(dtests["mtime_ns"]/1e9))).total_seconds()) if dsol and dtests else None
 skew8=abs((bsol-dt(utc(btests["mtime_ns"]/1e9))).total_seconds()) if bsol and btests else None
 clock_skew_suspected=bool(skew7 is not None and skew8 is not None and (skew7>120 or skew8>120))
 corroborated=bool(not clock_skew_suspected and board["valid"] and d["manifest_valid"] and b["manifest_valid"] and dsol and bsol and dtests and btests and dsol<bsol and dtests["mtime_ns"]<btests["mtime_ns"] and byline.get(153) and byline.get(155) and byline[153]>byline[155] and abs((byline[155]-bsol).total_seconds())<3)
 delta_repo7=(byline[153]-dsol).total_seconds() if byline.get(153) and dsol else None
 delta_repo8=(byline[155]-bsol).total_seconds() if byline.get(155) and bsol else None
 return {"board":board,"log":log,"repo_evidence":evidence,"original_line_refs":refs,"corroboration":{"independent_sources":["hash-validated board event sequence and SOLVED receipts","per-file filesystem mtimes with upstream manifest verification"],"dependency_solved_at":d["board_solved"]["at"] if d["board_solved"] else None,"build_solved_at":b["board_solved"]["at"] if b["board_solved"] else None,"dependency_tests_mtime":utc(dtests["mtime_ns"]/1e9) if dtests else None,"build_tests_mtime":utc(btests["mtime_ns"]/1e9) if btests else None,"repo7_log_timestamp_offset_seconds":delta_repo7,"repo8_log_timestamp_offset_seconds":delta_repo8,"repo7_board_vs_tests_mtime_seconds":skew7,"repo8_board_vs_tests_mtime_seconds":skew8,"clock_skew_suspected":clock_skew_suspected,"completion_order_corroborated":corroborated,"board_sequence_matches_log_order":bool(d["board_solved"] and b["board_solved"] and d["board_solved"]["seq"]<b["board_solved"]["seq"] and refs["DependencyProof"]["line"]<refs["BuildProof"]["line"]),"clock_authentication":"NOT VERIFIED"}}
def classify_reconciliation(t):
 c=t["corroboration"]
 if c.get("clock_skew_suspected"):
  return {"classification":"CLOCK_SKEW_SUSPECTED","cause":"NOT_VERIFIED","tampering_indicators":"NOT_VERIFIED","exact_cause":"NOT_VERIFIED","reconciliation":"BLOCK","basis":"Board event timestamps and file mtimes differ beyond the configured 120-second corroboration tolerance."}
 if c["completion_order_corroborated"]:
  return {"classification":"TIMESTAMP_TRANSCRIPTION_MISMATCH","append_order":"APPEND_ORDER_MATCHES_BOARD_SEQUENCE","cause":"LIKELY_TRANSCRIPTION_ERROR_OR_STALE_TIMESTAMP","tampering_indicators":"NONE_OBSERVED","exact_cause":"NOT_VERIFIED","reconciliation":"RECONCILED","basis":"Board sequence and SOLVED events plus manifest-verified file mtimes independently corroborate DependencyProof completion before BuildProof. Repo8 LIVE_LOG timestamp agrees with its board SOLVED event; Repo7 LIVE_LOG timestamp does not.","caveat":"Board event timestamps and filesystem mtimes are not cryptographically trusted wall-clock time; no claim about actor intent or exact cause."}
 if c.get("board_sequence_matches_log_order") is False:
  return {"classification":"OUT_OF_ORDER_APPEND_SUSPECTED","append_order":"BOARD_SEQUENCE_CONFLICTS_WITH_LOG_ORDER","cause":"NOT_VERIFIED","tampering_indicators":"NOT_VERIFIED","exact_cause":"NOT_VERIFIED","reconciliation":"BLOCK","basis":"Board completion sequence conflicts with the ordering of the referenced LIVE_LOG entries."}
 return {"classification":"UNRESOLVED_TEMPORAL_INCONSISTENCY","append_order":"NOT_VERIFIED","cause":"NOT_VERIFIED","tampering_indicators":"NOT_VERIFIED","exact_cause":"NOT_VERIFIED","reconciliation":"BLOCK","basis":"Independent evidence does not sufficiently corroborate a benign explanation."}
def create_erratum(t):
 verdict=classify_reconciliation(t); refs=t["original_line_refs"]
 original_ts={}
 for k,ref in refs.items():
  original_ts[k]=next(x["timestamp_text"] for x in t["log"]["timestamped"] if x["line"]==ref["line"])
 e={"schema":ERRATA_SCHEMA,"erratum_id":"RP21-001","created_at":datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),"finding":"Repo7/Repo8 LIVE_LOG timestamp inversion","original_log_sha256":t["log"]["sha256"],"original_log_bytes":t["log"]["bytes"],"original_log_lines":t["log"]["lines"],"original_lines":[{"repository":k,**v,"original_timestamp":original_ts[k]} for k,v in refs.items()],"corroboration":t["corroboration"],"verdict":verdict,"preservation":{"history_rewritten":False,"original_log_prefix_sha256":t["log"]["sha256"],"append_only":True}}
 return e
def verify_errata(path,work):
 path=Path(path); t=reconstruct(work); errors=[]; prev=ZERO; records=[]
 if not path.exists(): return {"valid":True,"entries":0,"head":prev,"errors":[],"records":[]}
 for no,line in enumerate(path.read_text().splitlines(),1):
  try:r=json.loads(line)
  except Exception:errors.append(f"invalid errata JSON line {no}");continue
  body={k:v for k,v in r.items() if k!="record_hash"}
  if r.get("previous_hash")!=prev:errors.append(f"errata previous hash mismatch line {no}")
  expected=digest((prev+canon(body)).encode())
  if not hmac.compare_digest(str(r.get("record_hash","")),expected):errors.append(f"errata record hash mismatch line {no}")
  # Original references must still match exact historical bytes and original prefix.
  # Always verify the captured original byte prefix, whether or not the log has since grown.
  prefix_len=r.get("original_log_bytes",0)
  if len(t["log"]["raw"])<prefix_len or digest(t["log"]["raw"][:prefix_len])!=r.get("preservation",{}).get("original_log_prefix_sha256"): errors.append("original LIVE_LOG prefix tampered")
  for ref in r.get("original_lines",[]):
   n=ref.get("line",0)
   if n<1 or n>len(t["log"]["line_bytes"]) or digest(t["log"]["line_bytes"][n-1])!=ref.get("line_sha256"): errors.append("original line hash mismatch "+str(n))
  fresh=classify_reconciliation(t)
  current_ts={x["line"]:x["timestamp_text"] for x in t["log"]["timestamped"]}
  expected_refs=[{"repository":k,**v,"original_timestamp":current_ts.get(v["line"])} for k,v in t["original_line_refs"].items()]
  if r.get("original_lines")!=expected_refs: errors.append("errata original-line references do not match source")
  record_corroboration=r.get("corroboration",{})
  if not record_corroboration or any(t["corroboration"].get(k)!=v for k,v in record_corroboration.items()): errors.append("errata corroboration evidence mismatch")
  record_verdict=r.get("verdict",{})
  required_verdict={"classification","cause","tampering_indicators","exact_cause","reconciliation","basis","caveat"}
  if not required_verdict.issubset(record_verdict) or any(fresh.get(k)!=v for k,v in record_verdict.items()): errors.append("errata verdict differs from independent re-evaluation")
  if r.get("verdict",{}).get("reconciliation")=="RECONCILED" and fresh["reconciliation"]!="RECONCILED": errors.append("uncorroborated RECONCILED claim")
  records.append(r); prev=r.get("record_hash",prev)
 return {"valid":not errors,"entries":len(records),"head":prev,"errors":errors,"records":records}
def append_errata(path,record,work):
 state=verify_errata(path,work)
 if not state["valid"]: raise ValueError("existing errata chain invalid: "+str(state["errors"]))
 row=dict(record); row["previous_hash"]=state["head"]; row["record_hash"]=digest((state["head"]+canon(row)).encode())
 Path(path).parent.mkdir(parents=True,exist_ok=True)
 with Path(path).open("a",encoding="utf-8") as f:f.write(canon(row)+"\n")
 return {"entry":state["entries"]+1,"record_hash":row["record_hash"]}
def make_report(work):
 t=reconstruct(work); cls=classify_reconciliation(t)
 repos=[]
 for r in REPOS:
  m=verify_manifest(Path(work)/r)
  repos.append({"repository":r,"manifest_valid":m["valid"],"manifest_sha256":m["manifest_sha256"],"entries":len(m["entries"]),"errors":m["errors"]})
 allm=all(x["manifest_valid"] for x in repos)
 return {"schema":REPORT_SCHEMA,"created_at":datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),"upstream_count":len(REPOS),"upstream_manifests":{"valid":allm,"verified":sum(x["manifest_valid"] for x in repos),"required":len(REPOS),"repositories":repos},"board_scan":{"valid":t["board"]["valid"],"entries":t["board"]["entries"],"head":t["board"]["head"],"errors":t["board"]["errors"],"inversions":t["board"]["inversions"],"duplicates":t["board"]["duplicates"],"gaps":t["board"]["gaps"]},"live_log_scan":{"valid":t["log"]["valid"],"sha256":t["log"]["sha256"],"bytes":t["log"]["bytes"],"lines":t["log"]["lines"],"inversions":t["log"]["inversions"],"invalid_timestamp_lines":t["log"]["invalid_timestamp_lines"],"duplicate_lines":t["log"]["duplicate_lines"]},"forensic_timeline":{"repositories":t["repo_evidence"],"original_line_refs":t["original_line_refs"],"corroboration":t["corroboration"]},"classification":cls,"reconciliation_verdict":cls["reconciliation"],"recovery_plan":[{"step":1,"action":"Preserve the original LIVE_LOG and board JSONL bytes; do not rewrite historical entries."},{"step":2,"action":"Retain the separate hash-referenced erratum and evidence snapshot."},{"step":3,"action":"For future entries, capture UTC timestamp and board sequence/hash in the same append-only checkpoint."},{"step":4,"action":"If trusted time becomes available, compare its signed receipt without replacing existing timestamps."},{"step":5,"action":"Keep any unresolved chronology finding BLOCK; do not infer intent."}],"limitations":["Board hash chain proves event-byte continuity, not trusted time or author identity.","Filesystem mtimes can be changed and are not trusted timestamps.","No independent signed timestamp authority or source-control history was available for Repo7/Repo8.","Exact cause and actor intent remain NOT VERIFIED.","A matching sequence/time pattern supports chronology, not absolute wall-clock authenticity."],"history_rewritten":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"assurance":"OFFLINE_READ_ONLY_FORENSICS"}
