import datetime, urllib.parse
from checks.url_checks import url_checks
from checks.brand_checks import brand_checks
from checks.network_checks import dns_and_tls, domain_age
from checks.content_checks import fetch_and_analyze
from checks.threat_intel import check_threat_intelligence
from core.ml_engine import predict_url
from core.intent import classify_intent
def analyze_target(url,console=None):
    if "://" not in url:url="https://"+url
    host=urllib.parse.urlsplit(url).hostname or ""
    if console: console.print("[green][✓] URL structure analyzed[/green]")
    u=url_checks(url)
    if console: console.print("[green][✓] DNS lookup completed[/green]\n[green][✓] SSL certificate checked[/green]")
    n=dns_and_tls(host)
    if console: console.print("[green][✓] WHOIS domain information checked[/green]")
    age=domain_age(host)
    if console: console.print("[green][✓] Brand impersonation checked[/green]")
    b=brand_checks(host)
    if console: console.print("[green][✓] Redirect chain and website content analyzed[/green]")
    c=fetch_and_analyze(url)
    if console: console.print("[green][✓] ML prediction completed[/green]")
    ml=predict_url(url)
    if console: console.print("[green][✓] Threat intelligence checked[/green]")
    ti=check_threat_intelligence(url)
    ev=u["evidence"]+n["evidence"]+age["evidence"]+b["evidence"]+c["evidence"]
    score=min(100, sum(e.get("points",0) for e in ev)*0.65 + ml["phishing_probability"]*0.35)
    score=round(score,1)
    verdict="PHISHING / HIGH RISK" if score>=70 else ("SUSPICIOUS" if score>=35 else "LOW RISK / NO STRONG SIGNAL")
    return {"scan_time":datetime.datetime.now().isoformat(),"target":url,"host":host,"url_checks":u,"network":n,"domain_age":age,"brand":b,"content":c,"ml":ml,"threat_intelligence":ti,"risk_score":score,"verdict":verdict,"intent":classify_intent(c["signals"]),"evidence":ev,"confidence":"HIGH" if score>=70 else ("MEDIUM" if score>=35 else "LOW")}
