import difflib
BRANDS=["paypal","google","microsoft","apple","amazon","facebook","instagram","netflix","sbi","hdfc","icici"]
def brand_checks(host):
 ev=[];matches=[]
 for b in BRANDS:
  ratio=max(difflib.SequenceMatcher(None,x.replace("-",""),b).ratio() for x in host.lower().split("."))
  if b in host.lower() or ratio>=.82:
   matches.append({"brand":b,"similarity":round(ratio*100,1)})
   ev.append({"severity":"high","message":f"Possible {b.upper()} impersonation signal","points":15})
 return {"evidence":ev,"matches":matches}
