# test_api.py
# Модульные тесты REST API для этапа test в GitHub Actions (ЛР№3 -> ЛР№4)

import os

import pytest
from fastapi.testclient import TestClient

# Изолированная тестовая БД SQLite
os.environ["DATABASE_URL"] = "sqlite:///./test_sast.db"

import Rest  # noqa: E402


@pytest.fixture(autouse=True)
def reset_database():
    """Пересоздаёт таблицы перед каждым тестом для полной изоляции."""
    Rest.Base.metadata.drop_all(bind=Rest.engine)
    Rest.Base.metadata.create_all(bind=Rest.engine)
    yield
    Rest.Base.metadata.drop_all(bind=Rest.engine)


client = TestClient(Rest.app)


def test_health_and_root():
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.json()["variant"] == 25

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"


def test_project_crud_and_conflict():
    r_create = client.post(
        "/projects",
        json={
            "name": "payments-api",
            "repo_url": "https://github.com/org/payments",
            "language": "python",
        },
    )
    assert r_create.status_code == 201
    pid = r_create.json()["id"]

    r_dup = client.post(
        "/projects",
        json={"name": "payments-api", "language": "python"},
    )
    assert r_dup.status_code == 409

    assert client.get(f"/projects/{pid}").status_code == 200
    assert client.get("/projects/999").status_code == 404


def test_scan_validate_triage_and_export():
    pid = client.post("/projects", json={"name": "core-sast"}).json()["id"]

    # Несуществующий проект -> 422
    r_bad = client.post("/scans", json={"project_id": 999})
    assert r_bad.status_code == 422

    # Успешное сканирование с SQLi -> FAIL на Quality Gate
    r_scan = client.post(
        "/scans",
        json={
            "project_id": pid,
            "commit_sha": "abcdef1",
            "files": [
                {
                    "path": "app/db.py",
                    "content": 'q = "SELECT * FROM u WHERE id=" + uid',
                }
            ],
        },
    )
    assert r_scan.status_code == 201
    scan = r_scan.json()
    sid = scan["id"]
    fid = scan["findings"][0]["id"]

    r_val = client.post(
        "/validate",
        json={"scan_id": sid, "max_allowed_severity": "medium"},
    )
    assert r_val.status_code == 200
    assert r_val.json()["quality_gate"] == "FAIL"

    # Разработчик не может подтвердить false_positive -> 403
    r_forbid = client.put(
        f"/scans/{sid}",
        json={
            "triage_updates": [
                {
                    "finding_id": fid,
                    "new_status": "false_positive",
                    "comment": "Тест роли",
                    "reviewer_role": "developer",
                }
            ]
        },
    )
    assert r_forbid.status_code == 403

    # Инженер ИБ переводит в false_positive -> PASS на Quality Gate
    r_ok = client.put(
        f"/scans/{sid}",
        json={
            "triage_updates": [
                {
                    "finding_id": fid,
                    "new_status": "false_positive",
                    "comment": "Ложное срабатывание",
                    "reviewer_role": "security_engineer",
                }
            ]
        },
    )
    assert r_ok.status_code == 200
    r_pass = client.post(
        "/validate",
        json={"scan_id": sid, "max_allowed_severity": "medium"},
    )
    assert r_pass.json()["quality_gate"] == "PASS"

    # Экспорт SARIF и сохранение в реестр отчётов
    r_exp = client.post("/export", json={"scan_id": sid, "format": "sarif"})
    assert r_exp.status_code == 200
    assert "2.1.0" in r_exp.json()["content"]
    assert len(client.get("/reports").json()) == 1

    # Каскадное удаление проекта удаляет сканы и отчёты
    r_del = client.delete(f"/projects/{pid}")
    assert r_del.status_code == 200
    assert r_del.json()["deleted_scans"] == 1
    assert r_del.json()["deleted_reports"] == 1