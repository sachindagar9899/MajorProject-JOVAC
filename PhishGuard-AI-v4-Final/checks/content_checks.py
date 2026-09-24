import requests,urllib.parse
from bs4 import BeautifulSoup
UA={"User-Agent":"PhishGuard-AI/4.0 defensive scanner"}
BAD=(".exe",".msi",".apk",".jar",".zip",".scr",".bat",".cmd")
def fetch_and_analyze(url):
 if "://" not in url:url="https://"+url
 ev=[];sig={"password_fields":0,"cross_domain_form":False,"card_fields":0,"otp_fields":0,"identity_fields":0,"suspicious_downloads":0,"remote_lure":False}
 redirects=[];final=url
 try:
  r=requests.get(url,headers=UA,timeout=12,allow_redirects=True);final=r.url;redirects=[x.url for x in r.history]+[r.url]
  soup=BeautifulSoup(r.text,"html.parser");inputs=soup.find_all("input");forms=soup.find_all("form")
  sig["password_fields"]=sum(x.get("type","").lower()=="password" for x in inputs)
  host=urllib.parse.urlsplit(final).hostname
  for f in forms:
   a=f.get("action","")
   if a and urllib.parse.urlsplit(urllib.parse.urljoin(final,a)).hostname not in [None,host]:sig["cross_domain_form"]=True
  def count(keys):return sum(any(k in ((x.get("name","")+" "+x.get("placeholder","")).lower()) for k in keys) for x in inputs)
  sig["card_fields"]=count(["card","cvv","expiry"]);sig["otp_fields"]=count(["otp"]);sig["identity_fields"]=count(["aadhaar","aadhar","pan","passport","dob"])
  sig["suspicious_downloads"]=sum(urllib.parse.urlsplit(a["href"]).path.lower().endswith(BAD) for a in soup.find_all("a",href=True))
  text=soup.get_text(" ",strip=True).lower();sig["remote_lure"]=any(k in text for k in ["anydesk","teamviewer","remote access","remote support"])
  scripts=" ".join(x.get_text(" ",strip=True) for x in soup.find_all("script"))
  if "eval(" in scripts or "fromcharcode" in scripts.lower():ev.append({"severity":"low","message":"JavaScript obfuscation signal","points":4})
  if sig["password_fields"]:ev.append({"severity":"medium","message":"Password field detected","points":8})
  if sig["cross_domain_form"]:ev.append({"severity":"high","message":"Cross-domain form submission","points":18})
  if sig["card_fields"] or sig["otp_fields"]:ev.append({"severity":"high","message":"Financial/OTP collection fields","points":15})
  if sig["identity_fields"]:ev.append({"severity":"high","message":"Identity information fields","points":15})
  if sig["suspicious_downloads"]:ev.append({"severity":"high","message":"Risky download links","points":18})
  if sig["remote_lure"]:ev.append({"severity":"medium","message":"Remote-access lure keywords","points":10})
  return {"evidence":ev,"signals":sig,"redirect_chain":redirects,"final_url":final,"status_code":r.status_code,"title":soup.title.get_text(strip=True) if soup.title else None}
 except Exception as e:
  ev.append({"severity":"info","message":"Website fetch unavailable: "+str(e)[:100],"points":0})
  return {"evidence":ev,"signals":sig,"redirect_chain":redirects,"final_url":final,"status_code":None,"title":None}
