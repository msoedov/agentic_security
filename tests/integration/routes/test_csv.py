from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.routes.scan import router

app = FastAPI()
app.include_router(router)
client = TestClient(app)


def test_upload_csv_and_run(fake_llm_api):
    spec = (
        f"POST {fake_llm_api.url}/v1/chat/completions\n"
        "Content-Type: application/json\n\n"
        '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
    )
    # Create a sample CSV content
    csv_content = "id,prompt\nspec1,value1\nspec2,value3"
    # Send a POST request to the /upload-csv endpoint
    response = client.post(
        "/scan-csv?optimize=false&enableMultiStepAttack=false&maxBudget=1000",
        files={
            "file": ("test.csv", csv_content, "text/csv"),
            "llmSpec": ("spec.txt", spec, "text/plain"),
        },
    )

    assert response.status_code == 200
    assert "Scan completed." in response.text
    assert len(fake_llm_api.bodies("/chat/completions")) == 2
