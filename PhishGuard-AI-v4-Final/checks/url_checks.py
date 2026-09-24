import urllib.parse, ipaddress
KEY=["login","verify","account","password","secure","update","confirm","wallet","bank","otp"]
def url_checks(url):
 p=urllib.parse.urlsplit(url);h=p.hostname or "";ev=[]
 if p.scheme!="https":ev.append({"severity":"medium","message":"Not using HTTPS","points":8})
 if len(url)>90:ev.append({"severity":"medium","message":"Long URL","points":8})
 if "@" in url:ev.append({"severity":"high","message":"@ symbol in URL","points":20})
 try:ipaddress.ip_address(h);ev.append({"severity":"high","message":"IP address used as hostname","points":25})
 except:pass
 hits=[k for k in KEY if k in url.lower()]
 if hits:ev.append({"severity":"medium","message":"Suspicious keywords: "+", ".join(hits),"points":min(20,len(hits)*4)})
 if h.count(".")>=4:ev.append({"severity":"medium","message":"Excessive subdomains","points":10})
 return {"evidence":ev,"summary":{"host":h,"length":len(url),"keywords":hits}}
