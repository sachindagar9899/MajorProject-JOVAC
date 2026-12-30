import asyncio
from app.main import (
    app,
    get_dashboard,
    list_assets,
    list_vulnerabilities,
    list_events,
    simulate_event,
    get_ai_brief,
    post_ai_chat,
    post_ai_triage,
    get_ai_remediation,
    get_report_summary,
    export_report,
)
from app.schemas import AIChatRequest
from app.database import Base, engine, SessionLocal
from app.seed import seed_database


def main():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
        d = get_dashboard(db)
        assert d["kpis"]["total_assets"] >= 8
        assert len(d["risk_trend"]) >= 14
        assert len(list_assets(db=db)) >= 8
        assert len(list_vulnerabilities(db=db)) >= 10
        assert len(list_events(db=db)) >= 8
        ev = simulate_event(db=db)
        assert ev.id > 0

        async def check_ai():
            b = await get_ai_brief(db=db)
            assert "summary" in b
            c = await post_ai_chat(AIChatRequest(message="What should I fix first?"), db=db)
            assert "CVE-" in c["reply"]
            t = await post_ai_triage(db=db)
            assert "findings" in t
            p = await get_ai_remediation(1, db=db)
            assert "playbook" in p

        asyncio.run(check_ai())
        rep = get_report_summary(db=db)
        assert "organization_posture" in rep
        csv_resp = export_report(format="csv", db=db)
        assert "CVE-2024-6387" in csv_resp.body.decode()
        print(
            "ALL_BACKEND_CHECKS_PASSED",
            "score=",
            d["risk"]["overall_score"],
            "grade=",
            d["risk"]["posture_grade"],
            "routes=",
            len(app.routes),
        )
    finally:
        db.close()


if __name__ == "__main__":
    main()

