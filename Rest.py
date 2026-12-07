# Rest.py
# REST API на FastAPI для варианта №25 «Анализатор безопасности (SAST)»
# Версия 1.1.0 (исправлено по результатам верификации 3.1-В)
# Трассировка ЛР№3 <- ЛР№2:
#   - Т1: Project, SourceFile, Scan, Finding, BaseRule (статический анализ)
#   - Т2: FilterCriteria, TriageDecision, QualityGateEvaluator (/validate)
#   - Т3: Report, IReportExporter — JSON / HTML / SARIF (/export, /reports)
#
# Установка: pip install "fastapi[standard]" uvicorn
# Запуск:    uvicorn Rest:app --reload --port 9000
# Swagger:   http://127.0.0.1:9000/docs

import hashlib
import html
import json
import os
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional, Tuple

from fastapi import FastAPI, HTTPException, Path, Query, status
from pydantic import BaseModel, Field, field_validator, model_validator

# ---------------------------------------------------------------------------
# Инициализация приложения FastAPI и метаданные OpenAPI / Swagger
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SAST Security Analyzer API",
    description=(
        "REST-интерфейс анализатора безопасности исходного кода (SAST) "
        "по моделям ЛР№1–ЛР№2 (вариант №25): CRUD по проектам и "
        "сканированиям, фильтрация находок, настройка правил, проверка "
        "Quality Gate (/validate) и экспорт отчётов (/export, /reports)."
    ),
    version="1.1.0",
)

# ---------------------------------------------------------------------------
# Константы и типовые алиасы предметной области (ЛР№1, ЛР№2)
# ---------------------------------------------------------------------------

LanguageType = Literal[
    "python", "javascript", "typescript", "java", "csharp", "go"
]
TriggerType = Literal["manual", "ci", "webhook"]
SeverityType = Literal["low", "medium", "high", "critical"]
FindingStatusType = Literal["new", "confirmed", "false_positive", "fixed"]
UserRoleType = Literal["developer", "security_engineer"]
ExportFormatType = Literal["json", "html", "sarif"]

SEVERITY_ORDER: Dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


# ---------------------------------------------------------------------------
# Pydantic-схемы: валидация входных и выходных данных (422 при ошибках)
# ---------------------------------------------------------------------------

class ProjectCreate(BaseModel):
    """Схема создания/обновления проекта (сущность ПРОЕКТ, ФТ-01)."""

    name: str = Field(
        ...,
        min_length=1,
        max_length=100,
        examples=["sast-demo-service"],
        description="Уникальное имя проекта",
    )
    repo_url: str = Field(
        default="https://github.com/example/sast-demo",
        examples=["https://github.com/example/sast-demo"],
        description="URL Git-репозитория проекта",
    )
    language: LanguageType = Field(
        default="python",
        examples=["python"],
        description="Основной язык исходного кода",
    )

    @field_validator("name")
    @classmethod
    def validate_name_not_blank(cls, value: str) -> str:
        """Запрещает имя проекта, состоящее только из пробелов."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Имя проекта не может быть пустым")
        return cleaned

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, value: str) -> str:
        """Проверяет, что URL репозитория начинается с http(s)://."""
        if not value.startswith(("http://", "https://")):
            raise ValueError(
                "repo_url должен начинаться с http:// или https://"
            )
        return value


class Project(ProjectCreate):
    """Модель проекта в хранилище."""

    id: int
    created_at: str


class SourceFileInput(BaseModel):
    """Исходный файл для статического анализа (сущность ИСХОДНЫЙ_ФАЙЛ)."""

    path: str = Field(..., min_length=1, examples=["app/db.py"])
    content: str = Field(
        ...,
        min_length=1,
        examples=['query = "SELECT * FROM users WHERE id=" + user_id'],
    )

    @field_validator("path")
    @classmethod
    def validate_safe_path(cls, value: str) -> str:
        """Проверяет, что путь не пустой и не содержит path traversal."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Путь к файлу не может быть пустым")
        parts = cleaned.replace("\\", "/").split("/")
        if ".." in parts or cleaned.startswith("/"):
            raise ValueError("Небезопасный путь к файлу (запрещено .. и /)")
        return cleaned


class Finding(BaseModel):
    """Найденная уязвимость (сущность НАХОДКА, ФТ-07, ФТ-08)."""

    id: int
    scan_id: int
    file_path: str
    line: int
    column_num: int
    rule_code: str
    cwe_id: str
    severity: SeverityType
    code_snippet: str
    status: FindingStatusType = "new"
    confidence: float = Field(..., ge=0.0, le=1.0)
    fingerprint: str


class TriageDecision(BaseModel):
    """Запись журнала аудита триажа (сущность РЕШЕНИЕ_ТРИАЖА, ФТ-10)."""

    finding_id: int
    old_status: FindingStatusType
    new_status: FindingStatusType
    comment: str
    reviewer_login: str
    reviewer_role: UserRoleType
    decided_at: str


class ScanCreate(BaseModel):
    """Запрос на запуск сканирования (Т1, ScanController.startScan)."""

    project_id: int = Field(..., ge=1, examples=[1])
    commit_sha: str = Field(
        default="a1b2c3d",
        min_length=4,
        max_length=40,
        examples=["a1b2c3d"],
        description="Хеш ревизии Git (hex)",
    )
    trigger_type: TriggerType = Field(default="manual", examples=["manual"])
    files: List[SourceFileInput] = Field(
        default_factory=lambda: [
            SourceFileInput(
                path="app/db.py",
                content='cursor.execute("SELECT * FROM u WHERE id=" + uid)',
            )
        ],
        min_length=1,
        description="Список исходных файлов для анализа",
    )

    @field_validator("commit_sha")
    @classmethod
    def validate_commit_sha(cls, value: str) -> str:
        """Проверяет, что commit_sha состоит из hex-символов."""
        if not re.fullmatch(r"[0-9a-fA-F]{4,40}", value):
            raise ValueError("commit_sha должен содержать только hex-символы")
        return value.lower()


class FindingTriageUpdate(BaseModel):
    """Обновление статуса находки при триаже (Т2, ФТ-10, ФТ-16)."""

    finding_id: int = Field(..., ge=1, examples=[1])
    new_status: FindingStatusType = Field(..., examples=["confirmed"])
    comment: str = Field(
        ...,
        min_length=1,
        examples=["Подтверждена SQL-инъекция при код-ревью"],
    )
    reviewer_login: str = Field(default="appsec_lead", min_length=1)
    reviewer_role: UserRoleType = Field(default="security_engineer")

    @field_validator("comment", "reviewer_login")
    @classmethod
    def validate_not_blank(cls, value: str) -> str:
        """Запрещает строки, состоящие только из пробелов."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Поле не может состоять только из пробелов")
        return cleaned


class ScanUpdate(BaseModel):
    """Обновление метаданных сканирования и/или триаж находок (PUT /scans)."""

    commit_sha: Optional[str] = Field(
        default=None, min_length=4, max_length=40
    )
    triage_updates: List[FindingTriageUpdate] = Field(default_factory=list)

    @field_validator("commit_sha")
    @classmethod
    def validate_optional_sha(cls, value: Optional[str]) -> Optional[str]:
        """Проверяет hex-формат commit_sha, если поле передано."""
        if value is None:
            return None
        if not re.fullmatch(r"[0-9a-fA-F]{4,40}", value):
            raise ValueError("commit_sha должен содержать только hex-символы")
        return value.lower()


class Scan(BaseModel):
    """Результат сканирования (сущность СКАНИРОВАНИЕ)."""

    id: int
    project_id: int
    commit_sha: str
    trigger_type: TriggerType
    status: Literal["completed", "failed"]
    started_at: str
    duration_ms: int
    findings: List[Finding]
    triage_audit: List[TriageDecision] = Field(default_factory=list)


class RuleInfo(BaseModel):
    """Представление правила безопасности SAST (сущность ПРАВИЛО, ФТ-13)."""

    rule_code: str
    cwe_id: str
    severity: SeverityType
    pattern: str
    is_active: bool
    confidence: float


class RuleUpdate(BaseModel):
    """Настройка правила безопасности Инженером ИБ (ФТ-13, ФТ-16)."""

    is_active: Optional[bool] = Field(default=None, examples=[True])
    severity: Optional[SeverityType] = Field(default=None, examples=["high"])
    reviewer_role: UserRoleType = Field(
        default="security_engineer",
        description="Роль пользователя (изменение доступно security_engineer)",
    )


class ValidateRequest(BaseModel):
    """Запрос проверки Quality Gate (Т2, QualityGateEvaluator.evaluate)."""

    scan_id: int = Field(..., ge=1, examples=[1])
    max_allowed_severity: SeverityType = Field(
        default="medium",
        examples=["medium"],
        description="Максимально допустимая критичность для статуса PASS",
    )


class ValidateResponse(BaseModel):
    """Результат проверки Quality Gate (PASS / FAIL)."""

    scan_id: int
    valid: bool
    quality_gate: Literal["PASS", "FAIL"]
    errors: List[str]
    summary: Dict[str, int]


class ExportRequest(BaseModel):
    """Запрос экспорта и сравнения ревизий (Т3, ReportController)."""

    scan_id: int = Field(..., ge=1, examples=[1])
    format: ExportFormatType = Field(default="json", examples=["json"])
    base_scan_id: Optional[int] = Field(
        default=None,
        ge=1,
        examples=[None],
        description="ID базового сканирования для сравнения «было/стало»",
    )

    @model_validator(mode="after")
    def validate_distinct_scans(self) -> "ExportRequest":
        """Запрещает сравнение сканирования с самим собой."""
        if (
            self.base_scan_id is not None
            and self.base_scan_id == self.scan_id
        ):
            raise ValueError(
                "base_scan_id не может совпадать с scan_id"
            )
        return self


class ExportResponse(BaseModel):
    """Результат экспорта отчёта (сущность ОТЧЁТ, ФТ-11, ФТ-12)."""

    id: int
    scan_id: int
    format: ExportFormatType
    file_name: str
    mime_type: str
    size_bytes: int
    generated_at: str
    comparison: Optional[Dict[str, int]] = None
    content: str


class ReportMetadata(BaseModel):
    """Краткие метаданные сохранённого отчёта (накопитель D6)."""

    id: int
    scan_id: int
    format: ExportFormatType
    file_name: str
    mime_type: str
    size_bytes: int
    generated_at: str
    comparison: Optional[Dict[str, int]] = None


# ---------------------------------------------------------------------------
# Доменная логика из ЛР№2: Правила SAST (BaseRule) и Стратегии экспорта
# ---------------------------------------------------------------------------

class BaseRule(ABC):
    """Абстрактное правило статического анализа (паттерн Посетитель, ЛР№2)."""

    rule_code: str
    cwe_id: str
    severity: SeverityType
    pattern: str
    is_active: bool = True
    confidence: float = 0.9

    def check_line(self, line_text: str) -> Optional[int]:
        """Возвращает номер колонки совпадения (1-based) или None."""
        if not self.is_active:
            return None
        match = re.search(self.pattern, line_text, flags=re.IGNORECASE)
        return (match.start() + 1) if match else None

    def to_schema(self) -> RuleInfo:
        """Сериализует правило в Pydantic-модель RuleInfo."""
        return RuleInfo(
            rule_code=self.rule_code,
            cwe_id=self.cwe_id,
            severity=self.severity,
            pattern=self.pattern,
            is_active=self.is_active,
            confidence=self.confidence,
        )


class SqlInjectionRule(BaseRule):
    """Правило поиска потенциальных SQL-инъекций (CWE-89)."""

    rule_code = "SAST-SQLI-001"
    cwe_id = "CWE-89"
    severity: SeverityType = "critical"
    pattern = r"(SELECT|INSERT|UPDATE|DELETE)\s+.+(\+|\{)"
    confidence = 0.95


class XssRule(BaseRule):
    """Правило поиска потенциальных XSS-уязвимостей (CWE-79)."""

    rule_code = "SAST-XSS-001"
    cwe_id = "CWE-79"
    severity: SeverityType = "high"
    pattern = r"(innerHTML\s*=|document\.write\s*\()"
    confidence = 0.90


class CommandRule(BaseRule):
    """Правило поиска опасных вызовов команд ОС и eval (CWE-78)."""

    rule_code = "SAST-CMD-001"
    cwe_id = "CWE-78"
    severity: SeverityType = "critical"
    pattern = r"(os\.system\s*\(|subprocess\.Popen\s*\(|eval\s*\()"
    confidence = 0.92


class SecretRule(BaseRule):
    """Правило поиска жёстко заданных секретов и паролей (CWE-798)."""

    rule_code = "SAST-SEC-001"
    cwe_id = "CWE-798"
    severity: SeverityType = "high"
    pattern = r"(password|api_key|secret_key)\s*=\s*['\"][^'\"]{4,}['\"]"
    confidence = 0.85


ACTIVE_RULES: List[BaseRule] = [
    SqlInjectionRule(),
    XssRule(),
    CommandRule(),
    SecretRule(),
]


def _make_fingerprint(rule_code: str, file_path: str, line: int) -> str:
    """Вычисляет SHA-256 fingerprint для дедупликации находок (ФТ-08)."""
    raw = f"{rule_code}:{file_path}:{line}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def run_sast_analysis(
    scan_id: int, files: List[SourceFileInput]
) -> List[Finding]:
    """Применяет активные правила к файлам и выполняет дедупликацию (Т1)."""
    findings: List[Finding] = []
    seen_fingerprints = set()
    finding_id = 1

    for src in files:
        lines_list = src.content.splitlines()
        for line_num, line_text in enumerate(lines_list, start=1):
            for rule in ACTIVE_RULES:
                col = rule.check_line(line_text)
                if col is None:
                    continue
                fp = _make_fingerprint(rule.rule_code, src.path, line_num)
                if fp in seen_fingerprints:
                    continue
                seen_fingerprints.add(fp)
                findings.append(
                    Finding(
                        id=finding_id,
                        scan_id=scan_id,
                        file_path=src.path,
                        line=line_num,
                        column_num=col,
                        rule_code=rule.rule_code,
                        cwe_id=rule.cwe_id,
                        severity=rule.severity,
                        code_snippet=line_text.strip(),
                        status="new",
                        confidence=rule.confidence,
                        fingerprint=fp,
                    )
                )
                finding_id += 1
    return findings


def compare_scans(current: Scan, base: Scan) -> Dict[str, int]:
    """Сравнивает две ревизии по fingerprint (новые/оставшиеся/исправл.)."""
    cur_fps = {f.fingerprint for f in current.findings}
    base_fps = {f.fingerprint for f in base.findings}
    return {
        "new": len(cur_fps - base_fps),
        "persisted": len(cur_fps & base_fps),
        "fixed": len(base_fps - cur_fps),
    }


class IReportExporter(ABC):
    """Интерфейс стратегии экспорта отчёта (паттерн Стратегия, ЛР№2)."""

    mime_type: str
    extension: str

    @abstractmethod
    def export(
        self,
        scan: Scan,
        comparison: Optional[Dict[str, int]],
    ) -> str:
        """Сериализует отчёт в целевой формат."""


class JsonExporter(IReportExporter):
    """Экспорт отчёта в формат JSON."""

    mime_type = "application/json"
    extension = "json"

    def export(
        self,
        scan: Scan,
        comparison: Optional[Dict[str, int]],
    ) -> str:
        payload = {
            "scan_id": scan.id,
            "project_id": scan.project_id,
            "commit_sha": scan.commit_sha,
            "findings_count": len(scan.findings),
            "comparison": comparison,
            "findings": [f.model_dump() for f in scan.findings],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)


class HtmlExporter(IReportExporter):
    """Экспорт отчёта в безопасный HTML (с экранированием от XSS)."""

    mime_type = "text/html"
    extension = "html"

    def export(
        self,
        scan: Scan,
        comparison: Optional[Dict[str, int]],
    ) -> str:
        rows = "".join(
            (
                f"<tr><td>{f.id}</td>"
                f"<td>{html.escape(f.rule_code)}</td>"
                f"<td>{html.escape(f.severity)}</td>"
                f"<td>{html.escape(f.file_path)}:{f.line}</td>"
                f"<td>{html.escape(f.status)}</td></tr>"
            )
            for f in scan.findings
        )
        safe_sha = html.escape(scan.commit_sha)
        diff_info = (
            f"<p>Сравнение: {html.escape(str(comparison))}</p>"
            if comparison
            else ""
        )
        return (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>SAST Report #{scan.id}</title></head><body>"
            f"<h1>Отчёт SAST #{scan.id} (commit {safe_sha})</h1>"
            f"{diff_info}<table border='1'><tr><th>ID</th><th>Правило</th>"
            "<th>Критичность</th><th>Локация</th><th>Статус</th></tr>"
            f"{rows}</table></body></html>"
        )


class SarifExporter(IReportExporter):
    """Экспорт отчёта в стандартный формат SARIF 2.1.0 (НФТ-05)."""

    mime_type = "application/sarif+json"
    extension = "sarif"

    def export(
        self,
        scan: Scan,
        comparison: Optional[Dict[str, int]],
    ) -> str:
        results = [
            {
                "ruleId": f.rule_code,
                "level": (
                    "error"
                    if f.severity in ("high", "critical")
                    else "warning"
                ),
                "message": {"text": f"{f.cwe_id}: {f.code_snippet}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {
                                "startLine": f.line,
                                "startColumn": f.column_num,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.fingerprint
                },
            }
            for f in scan.findings
        ]
        sarif_doc = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "SAST Security Analyzer",
                            "version": "1.1.0",
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif_doc, ensure_ascii=False, indent=2)


EXPORTERS: Dict[ExportFormatType, IReportExporter] = {
    "json": JsonExporter(),
    "html": HtmlExporter(),
    "sarif": SarifExporter(),
}


# ---------------------------------------------------------------------------
# In-memory хранилище (эмуляция накопителей D1–D6 до подключения PostgreSQL)
# ---------------------------------------------------------------------------

projects_db: Dict[int, Project] = {}
scans_db: Dict[int, Scan] = {}
reports_db: Dict[int, ReportMetadata] = {}
_next_project_id = 1
_next_scan_id = 1
_next_report_id = 1


# ---------------------------------------------------------------------------
# 1. Служебные маршруты (service): GET / и GET /health
# ---------------------------------------------------------------------------

@app.get("/", tags=["service"])
def root() -> dict:
    """Служебная информация о сервисе и ссылки на документацию."""
    return {
        "service": "SAST Security Analyzer API",
        "variant": 25,
        "version": "1.1.0",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", tags=["service"])
def health_check() -> dict:
    """Проверка работоспособности сервиса (для мониторинга и Docker)."""
    db_configured = bool(os.getenv("DATABASE_URL"))
    return {
        "status": "ok",
        "storage_mode": "postgresql_env" if db_configured else "in_memory",
        "projects_count": len(projects_db),
        "scans_count": len(scans_db),
        "reports_count": len(reports_db),
        "active_rules_count": sum(1 for r in ACTIVE_RULES if r.is_active),
    }


# ---------------------------------------------------------------------------
# 2. CRUD для проектов (/projects) — 5 маршрутов (Т1, ФТ-01)
# ---------------------------------------------------------------------------

@app.get("/projects", response_model=List[Project], tags=["projects"])
def list_projects() -> List[Project]:
    """Возвращает список всех зарегистрированных проектов."""
    return list(projects_db.values())


@app.post(
    "/projects",
    response_model=Project,
    status_code=status.HTTP_201_CREATED,
    tags=["projects"],
)
def create_project(payload: ProjectCreate) -> Project:
    """Создаёт проект с проверкой уникальности имени (409 при дубликате)."""
    global _next_project_id
    for existing in projects_db.values():
        if existing.name.lower() == payload.name.lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Проект с именем '{payload.name}' уже существует",
            )

    project = Project(
        id=_next_project_id,
        name=payload.name,
        repo_url=payload.repo_url,
        language=payload.language,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    projects_db[_next_project_id] = project
    _next_project_id += 1
    return project


@app.get("/projects/{project_id}", response_model=Project, tags=["projects"])
def get_project(
    project_id: int = Path(..., ge=1, description="ID проекта"),
) -> Project:
    """Возвращает один проект по ID или 404, если проект не найден."""
    project = projects_db.get(project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Проект с id={project_id} не найден",
        )
    return project


@app.put("/projects/{project_id}", response_model=Project, tags=["projects"])
def update_project(
    payload: ProjectCreate,
    project_id: int = Path(..., ge=1, description="ID проекта"),
) -> Project:
    """Обновляет существующий проект целиком (404 / 409)."""
    existing = projects_db.get(project_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Проект с id={project_id} не найден",
        )
    for pid, other in projects_db.items():
        if pid != project_id and other.name.lower() == payload.name.lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Проект с именем '{payload.name}' уже существует",
            )

    updated = Project(
        id=project_id,
        name=payload.name,
        repo_url=payload.repo_url,
        language=payload.language,
        created_at=existing.created_at,
    )
    projects_db[project_id] = updated
    return updated


@app.delete("/projects/{project_id}", tags=["projects"])
def delete_project(
    project_id: int = Path(..., ge=1, description="ID проекта"),
) -> dict:
    """Удаляет проект и каскадно удаляет его сканирования и отчёты (404)."""
    if project_id not in projects_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Проект с id={project_id} не найден",
        )
    del projects_db[project_id]

    removed_scan_ids = [
        sid for sid, scan in scans_db.items() if scan.project_id == project_id
    ]
    for sid in removed_scan_ids:
        del scans_db[sid]

    removed_report_ids = [
        rid
        for rid, rep in reports_db.items()
        if rep.scan_id in removed_scan_ids
    ]
    for rid in removed_report_ids:
        del reports_db[rid]

    return {
        "message": f"Проект id={project_id} удалён",
        "deleted_scans": len(removed_scan_ids),
        "deleted_reports": len(removed_report_ids),
    }


# ---------------------------------------------------------------------------
# 3. CRUD для сканирований и фильтрация находок (/scans) — Т1 и Т2
# ---------------------------------------------------------------------------

@app.get("/scans", response_model=List[Scan], tags=["scans"])
def list_scans(
    project_id: Optional[int] = Query(
        default=None, ge=1, description="Фильтр по ID проекта"
    ),
) -> List[Scan]:
    """Возвращает список сканирований с опциональной фильтрацией по проекту."""
    scans = list(scans_db.values())
    if project_id is not None:
        scans = [s for s in scans if s.project_id == project_id]
    return scans


@app.post(
    "/scans",
    response_model=Scan,
    status_code=status.HTTP_201_CREATED,
    tags=["scans"],
)
def create_scan(payload: ScanCreate) -> Scan:
    """Запускает SAST-сканирование файлов проекта (422 если project_id нет)."""
    global _next_scan_id
    if payload.project_id not in projects_db:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Проект с id={payload.project_id} не существует",
        )

    started = datetime.now(timezone.utc)
    findings = run_sast_analysis(_next_scan_id, payload.files)
    duration_ms = max(
        1, int((datetime.now(timezone.utc) - started).total_seconds() * 1000)
    )

    scan = Scan(
        id=_next_scan_id,
        project_id=payload.project_id,
        commit_sha=payload.commit_sha,
        trigger_type=payload.trigger_type,
        status="completed",
        started_at=started.isoformat(),
        duration_ms=duration_ms,
        findings=findings,
        triage_audit=[],
    )
    scans_db[_next_scan_id] = scan
    _next_scan_id += 1
    return scan


@app.get("/scans/{scan_id}", response_model=Scan, tags=["scans"])
def get_scan(
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
) -> Scan:
    """Возвращает результаты одного сканирования с находками (404)."""
    scan = scans_db.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )
    return scan


@app.get(
    "/scans/{scan_id}/findings",
    response_model=List[Finding],
    tags=["scans"],
)
def filter_findings(
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
    severity: Optional[SeverityType] = Query(default=None),
    file_path: Optional[str] = Query(default=None),
    rule_code: Optional[str] = Query(default=None),
    finding_status: Optional[FindingStatusType] = Query(
        default=None, alias="status"
    ),
) -> List[Finding]:
    """Фильтрует находки сканирования (Т2, ФТ-09, FilterCriteria)."""
    scan = scans_db.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )

    result = scan.findings
    if severity is not None:
        result = [f for f in result if f.severity == severity]
    if file_path is not None:
        result = [f for f in result if file_path in f.file_path]
    if rule_code is not None:
        result = [f for f in result if f.rule_code == rule_code]
    if finding_status is not None:
        result = [f for f in result if f.status == finding_status]
    return result


@app.put("/scans/{scan_id}", response_model=Scan, tags=["scans"])
def update_scan(
    payload: ScanUpdate,
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
) -> Scan:
    """Атомарно обновляет сканирование и применяет решения триажа (Т2)."""
    scan = scans_db.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )

    # Шаг 1: предварительная проверка всех обновлений (атомарность)
    findings_by_id = {f.id: f for f in scan.findings}
    validated: List[Tuple[Finding, FindingTriageUpdate]] = []
    for upd in payload.triage_updates:
        finding = findings_by_id.get(upd.finding_id)
        if finding is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"Находка id={upd.finding_id} не найдена в скане "
                    f"id={scan_id}"
                ),
            )
        if (
            upd.new_status == "false_positive"
            and upd.reviewer_role != "security_engineer"
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Подтверждать статус false_positive может только роль "
                    "security_engineer (ФТ-16)"
                ),
            )
        validated.append((finding, upd))

    # Шаг 2: применение изменений после успешной проверки всего пакета
    if payload.commit_sha is not None:
        scan.commit_sha = payload.commit_sha

    for finding, upd in validated:
        decision = TriageDecision(
            finding_id=finding.id,
            old_status=finding.status,
            new_status=upd.new_status,
            comment=upd.comment,
            reviewer_login=upd.reviewer_login,
            reviewer_role=upd.reviewer_role,
            decided_at=datetime.now(timezone.utc).isoformat(),
        )
        finding.status = upd.new_status
        scan.triage_audit.append(decision)

    scans_db[scan_id] = scan
    return scan


@app.delete("/scans/{scan_id}", tags=["scans"])
def delete_scan(
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
) -> dict:
    """Удаляет сканирование и связанные с ним отчёты (404)."""
    if scan_id not in scans_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )
    del scans_db[scan_id]
    removed_reports = [
        rid for rid, rep in reports_db.items() if rep.scan_id == scan_id
    ]
    for rid in removed_reports:
        del reports_db[rid]
    return {
        "message": f"Сканирование id={scan_id} удалено",
        "deleted_reports": len(removed_reports),
    }


# ---------------------------------------------------------------------------
# 4. Управление правилами безопасности (/rules) — Т1, ФТ-13, ФТ-16
# ---------------------------------------------------------------------------

@app.get("/rules", response_model=List[RuleInfo], tags=["rules"])
def list_rules() -> List[RuleInfo]:
    """Возвращает список правил безопасности SAST и их статусы."""
    return [rule.to_schema() for rule in ACTIVE_RULES]


@app.patch("/rules/{rule_code}", response_model=RuleInfo, tags=["rules"])
def update_rule(rule_code: str, payload: RuleUpdate) -> RuleInfo:
    """Включает/отключает правило и меняет критичность (только Инженер ИБ)."""
    if payload.reviewer_role != "security_engineer":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Настраивать правила может только security_engineer",
        )
    for rule in ACTIVE_RULES:
        if rule.rule_code == rule_code:
            if payload.is_active is not None:
                rule.is_active = payload.is_active
            if payload.severity is not None:
                rule.severity = payload.severity
            return rule.to_schema()
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Правило '{rule_code}' не найдено",
    )


# ---------------------------------------------------------------------------
# 5. Операции (/validate, /export, /reports) — Т2 Quality Gate и Т3 Отчёты
# ---------------------------------------------------------------------------

@app.post(
    "/validate",
    response_model=ValidateResponse,
    tags=["operations"],
)
def validate_scan(req: ValidateRequest) -> ValidateResponse:
    """Проверяет порог Quality Gate для CI/CD (Т2, ФТ-14)."""
    scan = scans_db.get(req.scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={req.scan_id} не найдено",
        )

    threshold = SEVERITY_ORDER[req.max_allowed_severity]
    errors: List[str] = []
    summary: Dict[str, int] = {
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }

    for finding in scan.findings:
        if finding.status not in ("new", "confirmed"):
            continue
        summary[finding.severity] += 1
        if SEVERITY_ORDER[finding.severity] > threshold:
            errors.append(
                f"[{finding.severity.upper()}] {finding.rule_code} "
                f"в {finding.file_path}:{finding.line} "
                f"(статус: {finding.status})"
            )

    is_valid = len(errors) == 0
    return ValidateResponse(
        scan_id=scan.id,
        valid=is_valid,
        quality_gate="PASS" if is_valid else "FAIL",
        errors=errors,
        summary=summary,
    )


@app.post(
    "/export",
    response_model=ExportResponse,
    tags=["operations"],
)
def export_report(req: ExportRequest) -> ExportResponse:
    """Формирует, сохраняет и экспортирует отчёт JSON/HTML/SARIF (Т3)."""
    global _next_report_id
    scan = scans_db.get(req.scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={req.scan_id} не найдено",
        )

    comparison: Optional[Dict[str, int]] = None
    if req.base_scan_id is not None:
        base_scan = scans_db.get(req.base_scan_id)
        if base_scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"Базовое сканирование id={req.base_scan_id} не найдено"
                ),
            )
        if base_scan.project_id != scan.project_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "Нельзя сравнивать сканирования разных проектов "
                    f"({scan.project_id} и {base_scan.project_id})"
                ),
            )
        comparison = compare_scans(scan, base_scan)

    exporter = EXPORTERS[req.format]
    content = exporter.export(scan, comparison)
    file_name = f"sast_report_scan_{scan.id}.{exporter.extension}"
    size_bytes = len(content.encode("utf-8"))
    generated_at = datetime.now(timezone.utc).isoformat()

    report_id = _next_report_id
    reports_db[report_id] = ReportMetadata(
        id=report_id,
        scan_id=scan.id,
        format=req.format,
        file_name=file_name,
        mime_type=exporter.mime_type,
        size_bytes=size_bytes,
        generated_at=generated_at,
        comparison=comparison,
    )
    _next_report_id += 1

    return ExportResponse(
        id=report_id,
        scan_id=scan.id,
        format=req.format,
        file_name=file_name,
        mime_type=exporter.mime_type,
        size_bytes=size_bytes,
        generated_at=generated_at,
        comparison=comparison,
        content=content,
    )


@app.get("/reports", response_model=List[ReportMetadata], tags=["operations"])
def list_reports(
    scan_id: Optional[int] = Query(
        default=None, ge=1, description="Фильтр по ID сканирования"
    ),
) -> List[ReportMetadata]:
    """Возвращает историю сформированных отчётов (накопитель D6)."""
    reports = list(reports_db.values())
    if scan_id is not None:
        reports = [r for r in reports if r.scan_id == scan_id]
    return reports
