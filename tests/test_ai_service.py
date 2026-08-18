from app import create_app
from app.models import Alert
from app.services.ai_service import AIService


app = create_app()

with app.app_context():

    print("=" * 60)
    print("CYBERSENTINEL AI SECURITY ANALYSIS TEST")
    print("=" * 60)

    ai_service = AIService()

    print(
        f"\nAI Model: {ai_service.model}"
    )

    print(
        f"Ollama Available: "
        f"{ai_service.is_available()}"
    )

    alert = Alert.query.order_by(
        Alert.id.desc()
    ).first()

    if not alert:

        print("\nNo alerts found.")

    else:

        print(
            f"\nAnalyzing Alert: "
            f"{alert.title}"
        )

        print(
            f"Risk Score: "
            f"{alert.risk_score}"
        )

        print(
            f"Severity: "
            f"{alert.severity}"
        )

        print("\nGenerating AI analysis...")

        analysis = ai_service.analyze_alert(
            alert
        )

        print("\n" + "=" * 60)
        print("AI SECURITY ANALYSIS")
        print("=" * 60)

        print(analysis)

        print("\n" + "=" * 60)
        print("AI TEST COMPLETE")
        print("=" * 60)