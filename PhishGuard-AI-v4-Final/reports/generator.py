import os,json,datetime
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
from reportlab.lib.styles import getSampleStyleSheet
BASE=os.path.dirname(os.path.dirname(__file__));OUT=os.path.join(BASE,"reports","output");os.makedirs(OUT,exist_ok=True)
def generate_reports(r):
 stamp=datetime.datetime.now().strftime("%Y%m%d_%H%M%S");r["report_id"]=stamp
 paths={k:os.path.join(OUT,f"scan_{stamp}.{ext}") for k,ext in [("json","json"),("txt","txt"),("pdf","pdf")]}
 with open(paths["json"],"w") as f:json.dump(r,f,indent=2,default=str)
 lines=["PHISHGUARD-AI v4.0 AUTOMATIC SECURITY REPORT","Target: "+r["target"],"Risk Score: "+str(r["risk_score"])+"/100","Verdict: "+r["verdict"],"ML: "+r["ml"]["label"]+" ("+str(round(r["ml"]["confidence"],2))+"%)","Likely Purpose: "+r["intent"]["likely_purpose"],"","EVIDENCE:"]+[f"[{e.get('severity','info').upper()}] {e['message']}" for e in r["evidence"]]
 open(paths["txt"],"w").write("\n".join(lines))
 story=[];st=getSampleStyleSheet();story+=[Paragraph("PhishGuard-AI v4.0 Security Report",st["Title"]),Spacer(1,12)]
 for x in lines[1:]:story += [Paragraph(escape(x),st["BodyText"]),Spacer(1,5)]
 SimpleDocTemplate(paths["pdf"],pagesize=A4).build(story)
 with open(os.path.join(OUT,"history.jsonl"),"a") as f:f.write(json.dumps({"time":r["scan_time"],"target":r["target"],"score":r["risk_score"],"verdict":r["verdict"]})+"\\n")
 return paths
def list_reports():
 fs=[x for x in os.listdir(OUT) if x.endswith((".pdf",".txt",".json"))]
 return "\\n".join(fs) if fs else "No reports available."
