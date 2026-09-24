from rich.console import Console
from rich.prompt import Prompt
from utils.ui import banner, show_result, show_history, show_module
from core.analyzer import analyze_target
from checks.qr_checks import extract_qr_url
from core.ml_engine import predict_url, model_status
from reports.generator import generate_reports, list_reports
from checks.network_checks import dns_and_tls, domain_age
from checks.content_checks import fetch_and_analyze
from checks.threat_intel import check_threat_intelligence

console=Console()

def ask_url():
    return Prompt.ask("Enter target URL").strip()

def full_scan(url):
    r=analyze_target(url, console=console)
    paths=generate_reports(r)
    r["report_paths"]=paths
    show_result(r)
    console.print("\n[bold green]Automatic reports:[/bold green]")
    for k,v in paths.items(): console.print(f"  [cyan]{k.upper()}[/cyan] {v}")

def main():
    while True:
        banner()
        console.print("[cyan][1][/cyan] 🔍 Full Hybrid URL / Website Scan")
        console.print("[cyan][2][/cyan] 🤖 ML Phishing Prediction")
        console.print("[cyan][3][/cyan] 🌐 Domain & Network Intelligence")
        console.print("[cyan][4][/cyan] 🧠 Website Behaviour Analysis")
        console.print("[cyan][5][/cyan] 📱 QR / Quishing Scanner")
        console.print("[cyan][6][/cyan] 🛡 Threat Intelligence Lookup")
        console.print("[cyan][7][/cyan] 📊 Scan History")
        console.print("[cyan][8][/cyan] 📄 Reports")
        console.print("[cyan][0][/cyan] ❌ Exit")
        c=Prompt.ask("\nPhishGuard-AI > Select Module", choices=[str(i) for i in range(9)])
        if c=="0": break
        try:
            if c=="1":
                full_scan(ask_url())
            elif c=="2":
                show_module("MACHINE LEARNING DETECTION")
                url=ask_url(); console.print("[cyan]→ Extracting URL features...[/cyan]")
                console.print("[cyan]→ Loading trained model...[/cyan]")
                p=predict_url(url)
                console.print(f"\n[bold]Model:[/bold] {p['model']}")
                console.print(f"[bold]Prediction:[/bold] {'🚨 PHISHING' if p['label']=='PHISHING' else '✅ LEGITIMATE'}")
                console.print(f"[bold]Model Confidence:[/bold] {p['confidence']:.2f}%")
                console.print(f"[dim]Model status: {model_status()}[/dim]")
            elif c=="3":
                show_module("DOMAIN & NETWORK INTELLIGENCE")
                from urllib.parse import urlsplit
                url=ask_url()
                if "://" not in url: url="https://"+url
                host=urlsplit(url).hostname
                n=dns_and_tls(host); a=domain_age(host)
                console.print(n); console.print(a)
            elif c=="4":
                show_module("WEBSITE BEHAVIOUR ANALYSIS")
                url=ask_url(); x=fetch_and_analyze(url)
                console.print(x)
            elif c=="5":
                show_module("QR / QUISHING SCANNER")
                path=Prompt.ask("Enter QR image path")
                url=extract_qr_url(path)
                console.print(f"[green]✓ QR detected[/green]\nExtracted URL: {url}")
                full_scan(url)
            elif c=="6":
                show_module("THREAT INTELLIGENCE")
                console.print(check_threat_intelligence(ask_url()))
            elif c=="7":
                show_history()
            elif c=="8":
                console.print(list_reports())
        except Exception as e:
            console.print(f"[bold red]Error:[/bold red] {e}")
        input("\nPress Enter to continue...")

if __name__=="__main__":
    main()
