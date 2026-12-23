from app import app, db, Asset, Vulnerability, Finding

with app.app_context():

    print("Database Location:")
    print(db.engine.url.database)

    print("\nDatabase Record Counts:")

    print("Assets:", Asset.query.count())

    print("Vulnerabilities:", Vulnerability.query.count())

    print("Findings:", Finding.query.count())

    print("\nFinding Records:")

    findings = Finding.query.all()

    for finding in findings:

        print({
            "id": finding.id,
            "asset_id": finding.asset_id,
            "vulnerability_id": finding.vulnerability_id,
            "status": finding.status,
            "risk_score": finding.risk_score
        })