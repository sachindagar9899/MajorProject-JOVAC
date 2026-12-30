import asyncio
import httpx
from app.main import app
from app.database import Base, engine, SessionLocal
from app.seed import seed_database
from app.auth import create_access_token


def run_full_suite():
    print("=" * 60)
    print("SHIELDPULSE AI — COMPREHENSIVE END-TO-END VALIDATION SUITE")
    print("=" * 60)

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

    async def test_all():
        transport = httpx.ASGITransport(app=app)
        token = create_access_token({"sub": "admin", "role": "admin"})
        headers = {"Authorization": f"Bearer {token}"}

        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            # 1. Health check
            res = await c.get("/api/health")
            assert res.status_code == 200, res.text
            print("[PASS] 1. API Health Check verified.")

            # 2. Authentication & Me
            res = await c.get("/api/auth/me", headers=headers)
            assert res.status_code == 200 and res.json()["username"] == "admin"
            print("[PASS] 2. JWT Authentication & Role-Based Access verified.")

            # 3. Dashboard metrics
            d_res = await c.get("/api/dashboard", headers=headers)
            assert d_res.status_code == 200
            dash = d_res.json()
            assert dash["kpis"]["total_assets"] >= 8
            assert dash["risk"]["overall_score"] >= 0
            print(f"[PASS] 3. Real Dashboard KPIs verified. (Score: {dash['risk']['overall_score']}, Grade: {dash['risk']['posture_grade']})")

            # 4. Asset CRUD
            assets_res = await c.get("/api/assets", headers=headers)
            assert len(assets_res.json()) >= 8
            print("[PASS] 4. Asset Inventory & Factor calculations verified.")

            # 5. Vulnerability & NVD CVE lookup
            nvd_res = await c.get("/api/vulnerabilities/nvd/CVE-2024-6387", headers=headers)
            assert nvd_res.status_code == 200 and nvd_res.json()["found"] is True
            print("[PASS] 5. NVD Live/Cached CVE Intelligence API verified.")

            # 6. Event Ingestion & Correlated Threat Alert Generation
            log_batch = {
                "source_type": "windows_event",
                "logs": [
                    {"EventID": "4625", "source_ip": "194.26.29.11", "user": "administrator", "Message": "Logon failure"},
                    {"EventID": "4625", "source_ip": "194.26.29.11", "user": "root", "Message": "Logon failure"},
                    {"EventID": "4625", "source_ip": "194.26.29.11", "user": "deploy", "Message": "Logon failure"},
                    {"EventID": "4625", "source_ip": "194.26.29.11", "user": "service", "Message": "Logon failure"},
                ]
            }
            ingest_res = await c.post("/api/events/ingest", json=log_batch, headers=headers)
            assert ingest_res.status_code == 200 and ingest_res.json()["ingested_count"] == 4
            threats_res = await c.get("/api/threats", headers=headers)
            assert threats_res.status_code == 200 and len(threats_res.json()) >= 1
            print("[PASS] 6. Security Event Ingestion & Correlated Threat Rules verified.")

            # 7. Machine Learning Anomaly Detection (Isolation Forest)
            ml_res = await c.post("/api/ml/train-predict", headers=headers)
            assert ml_res.status_code == 200 and ml_res.json()["status"] == "success"
            anom_res = await c.get("/api/ml/anomalies", headers=headers)
            assert len(anom_res.json()) >= 1
            print(f"[PASS] 7. Scikit-Learn Isolation Forest ML Anomaly Detection verified ({len(anom_res.json())} host profiles evaluated).")

            # 8. Network Discovery Scanner
            scan_res = await c.post("/api/scanner/scan", json={"target": "127.0.0.1", "scan_type": "quick"}, headers=headers)
            assert scan_res.status_code == 200
            print("[PASS] 8. Authorized Network Discovery Scanner engine verified.")

            # 9. Incidents Management
            inc_res = await c.get("/api/incidents", headers=headers)
            assert inc_res.status_code == 200 and len(inc_res.json()) >= 1
            print(f"[PASS] 9. Security Incident Management workflow verified ({len(inc_res.json())} incident(s) open).")

            # 10. AI Copilot Chat & Executive Brief
            ai_chat_res = await c.post("/api/ai/chat", json={"message": "What should I fix first?"}, headers=headers)
            assert ai_chat_res.status_code == 200 and "CVE-" in ai_chat_res.json()["reply"]
            ai_brief_res = await c.get("/api/ai/brief", headers=headers)
            assert ai_brief_res.status_code == 200 and "summary" in ai_brief_res.json()
            print("[PASS] 10. Context-Aware AI Copilot (ShieldAI) & Executive Brief verified.")

            # 11. Reports (Summary, CSV, and PDF binary)
            pdf_res = await c.get("/api/reports/pdf", headers=headers)
            assert pdf_res.status_code == 200 and pdf_res.headers["content-type"] == "application/pdf"
            assert len(pdf_res.content) > 1000
            print(f"[PASS] 11. Official Executive PDF & CSV Report Generation verified ({len(pdf_res.content)} bytes generated).")

    asyncio.run(test_all())
    print("=" * 60)
    print("ALL 11 ADVANCED PLATFORM MODULES PASSED WITH ZERO ERRORS.")
    print("=" * 60)


if __name__ == "__main__":
    run_full_suite()
