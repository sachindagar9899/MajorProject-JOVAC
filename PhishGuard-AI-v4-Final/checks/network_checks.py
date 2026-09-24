import socket,ssl,datetime
def dns_and_tls(host):
 ev=[];ips=[]
 try:ips=sorted(set(socket.gethostbyname_ex(host)[2]))
 except:ev.append({"severity":"info","message":"DNS resolution unavailable","points":0})
 tls={}
 try:
  ctx=ssl.create_default_context()
  with socket.create_connection((host,443),timeout=6) as s:
   with ctx.wrap_socket(s,server_hostname=host) as ss:
    cert=ss.getpeercert();tls={"valid":True,"notAfter":cert.get("notAfter")}
 except: tls={"valid":False};ev.append({"severity":"low","message":"TLS verification unavailable/failed","points":4})
 return {"evidence":ev,"ips":ips,"tls":tls}
def domain_age(host):
 try:
  import whois
  w=whois.whois(host);d=w.creation_date
  if isinstance(d,list):d=d[0]
  if d and d.tzinfo:d=d.astimezone(datetime.timezone.utc).replace(tzinfo=None)
  age=(datetime.datetime.utcnow()-d).days if d else None
  ev=[{"severity":"medium","message":f"Recently registered domain ({age} days)","points":10}] if age is not None and age<30 else []
  return {"evidence":ev,"age_days":age}
 except:return {"evidence":[],"age_days":None}
