"""A malformed request must not echo submitted values (passwords, tokens) in the 422 body or the log."""
import logging

from fastapi.testclient import TestClient
from pydantic import BaseModel

from siorf.api.server import create_app

SECRET = "hunter2-do-not-echo"


class Body(BaseModel):
    password: int


def test_validation_error_drops_submitted_value(caplog):
    app = create_app()

    @app.post("/api/v1/_validation_probe")
    def probe(body: Body):
        return {}

    caplog.set_level(logging.WARNING)
    # no lifespan: only the exception handler is under test
    response = TestClient(app).post(
        "/api/v1/_validation_probe",
        json={"password": SECRET},
        headers={"Authorization": "Bearer test"},
    )
    assert response.status_code == 422, response.text
    assert SECRET not in response.text
    assert SECRET not in "".join(str(r.__dict__) for r in caplog.records)
    assert "password" in response.text  # the field is still named
