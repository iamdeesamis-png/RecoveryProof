import hashlib,hmac,json,re
from pathlib import Path
from .core import canon,digest
ZERO="0"*64
SECRET=re.compile(r"(?i)(password|secret|token|private.?key|credential|authorization|api.?key|email|phone|serial|device.?id)")
def redact(x):
 if isinstance(x,dict):return {str(k):("[REDACTED]" if SECRET.search(str(k)) else redact(v)) for k,v in x.items()}
 if isinstance(x,list):return [redact(v) for v in x]
 if isinstance(x,str):return re.sub(r"(?i)(token|password|secret|api[_-]?key)=\S+",r"\1=[REDACTED]",x)
 return x
class Audit:
 def __init__(self,path):self.path=Path(path)
 def verify(self):
  prev=ZERO;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   n+=1;r=json.loads(line);body={k:v for k,v in r.items() if k!="record_hash"}
   if r.get("sequence")!=n or r.get("previous_hash")!=prev:raise ValueError("audit sequence/fork")
   exp=digest((prev+canon(body)).encode())
   if not hmac.compare_digest(exp,str(r.get("record_hash",""))):raise ValueError("audit hash mismatch")
   prev=r["record_hash"]
  return {"valid":True,"entries":n,"head":prev}
 def append(self,event):
  st=self.verify();safe=redact(event);row={"sequence":st["entries"]+1,"previous_hash":st["head"],"event":safe}
  row["record_hash"]=digest((st["head"]+canon(row)).encode())
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canon(row)+"\n")
  return {"entry":row["sequence"],"record_hash":row["record_hash"]}
