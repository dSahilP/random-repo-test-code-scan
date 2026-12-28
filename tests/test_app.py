from app_vuln import app


def test_run_ls():
    client = app.test_client()
    assert client.get("/run?cmd=ls").status_code == 200
