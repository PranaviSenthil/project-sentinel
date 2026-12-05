from adaption import Adaption

client = Adaption()

print("SENTINEL AI Engine starting...")
print("Analyzing sample incident...\n")

response = client.responses.create(
    model="qwen3.5-397b",
    instructions="""
    You are SENTINEL, an AI-powered cloud
    operations and self-healing assistant.

    Analyze infrastructure failures using
    the available evidence.

    Never assume unsupported root causes.
    Recommend safe recovery actions.
    """,
    input="""
    Service: Order Service
    Platform: AWS EC2 and Docker
    Container status: Exited
    HTTP status: 503
    CPU usage: 25%
    Database status: Healthy

    Analyze this incident and provide:
    1. Failure detected
    2. Probable root cause
    3. Supporting evidence
    4. Severity
    5. Recommended recovery action
    6. Recovery verification steps
    """
)

print(response.output_text)