import os,json
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
console=Console();BASE=os.path.dirname(os.path.dirname(__file__))
def banner():
 os.system("clear" if os.name!="nt" else "cls")
 console.print(Panel.fit("[bold cyan]🛡 PHISHGUARD-AI v4.0[/bold cyan]\\n[bold]Advanced Hybrid Phishing Detection Framework[/bold]\\n[dim]ML • URL • Website • QR • Behaviour • Threat Intel[/dim]",border_style="cyan"))
def show_module(name):console.print(Panel.fit(f"[bold cyan]{name}[/bold cyan]",border_style="cyan"))
def show_result(r):
 show_module("FINAL SECURITY ANALYSIS")
 console.print(f"Target: {r['target']}\\nRisk Score: [bold]{r['risk_score']}/100[/bold]\\nML Prediction: [bold]{r['ml']['label']}[/bold]\\nML Confidence: {r['ml']['confidence']:.2f}%\\nBrand Signals: {r['brand']['matches']}\\nDomain Age: {r['domain_age']['age_days']} days\\nLikely Attack Purpose: [bold]{r['intent']['likely_purpose']}[/bold]\\n\\nFINAL VERDICT: [bold red]{r['verdict']}[/bold red]")
 t=Table(title="Evidence");t.add_column("Severity");t.add_column("Finding")
 for e in r["evidence"]:t.add_row(e.get("severity","info"),e.get("message",""))
 console.print(t)
 console.print("[yellow]Recommendation: Do not enter passwords, personal/banking data, or download files until independently verified.[/yellow]")
def show_history():
 p=os.path.join(BASE,"reports","output","history.jsonl")
 if not os.path.exists(p):console.print("No scan history.");return
 t=Table(title="Scan History");t.add_column("Time");t.add_column("Target");t.add_column("Score");t.add_column("Verdict")
 for l in open(p):
  x=json.loads(l);t.add_row(x["time"],x["target"],str(x["score"]),x["verdict"])
 console.print(t)
