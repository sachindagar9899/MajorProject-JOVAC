import re, urllib.parse, ipaddress, numpy as np
FEATURE_NAMES=["url_length","host_length","dot_count","hyphen_count","digit_count","subdomain_count","has_https","has_ip","at_symbol","keyword_count","path_length","query_length"]
KEYWORDS=["login","signin","verify","account","password","secure","update","confirm","wallet","bank","otp","free"]
def normalize(url):
    return url if re.match(r"^https?://",url,re.I) else "https://"+url
def extract_features(url):
    u=normalize(url); p=urllib.parse.urlsplit(u); host=p.hostname or ""
    try: ipaddress.ip_address(host); has_ip=1
    except: has_ip=0
    return np.array([[
        len(u),len(host),u.count("."),u.count("-"),sum(c.isdigit() for c in u),
        max(0,host.count(".")-1),int(p.scheme=="https"),has_ip,int("@" in u),
        sum(k in u.lower() for k in KEYWORDS),len(p.path),len(p.query)
    ]],dtype=float)
