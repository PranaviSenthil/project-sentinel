from pydantic import ValidationError
from schemas import IncidentAnalysis

valid_response = {
    "service": "Order Service",
    "incident_detected": True,
    "incident_type": "CONTAINER_STOPPED",
    "severity": "HIGH",
    "confirmed_facts": ["Container exited"],
    "probable_root_cause": "Unknown",
    "root_cause_confirmed": False,
    "missing_evidence": ["Container logs"],
    "recommended_action": "Collect logs",
    "verification_steps": ["Check HTTP health"]
}

missing_field = valid_response.copy()
del missing_field["service"]

test_cases = {
    "Valid response": valid_response,

    "Invalid incident type": {
        **valid_response,
        "incident_type": "RANDOM_FAILURE"
    },

    "Invalid severity": {
        **valid_response,
        "severity": "EXTREME"
    },

    "Missing required field": missing_field,

    "Incorrect data type": {
        **valid_response,
        "incident_detected": "yes"
    },

    "Unexpected extra field": {
        **valid_response,
        "execute_command": "restart server"
    }
}

passed = 0

for name, data in test_cases.items():

    expected_valid = name == "Valid response"

    try:
        IncidentAnalysis.model_validate(data)
        accepted = True

    except ValidationError:
        accepted = False

    if accepted == expected_valid:
        print(f"PASS: {name}")
        passed += 1
    else:
        print(f"FAIL: {name}")

print(f"\nTests passed: {passed}/{len(test_cases)}")