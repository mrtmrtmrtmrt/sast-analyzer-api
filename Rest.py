# Rest.py
# REST API на FastAPI + SQLAlchemy (PostgreSQL / SQLite)
# Вариант №25 «Анализатор безопасности исходного кода (SAST)»
# Версия 1.2.0 (полный профиль ЛР№3, уровень У4):
#   - ORM-модели SQLAlchemy с индексами по FK и каскадным удалением
#   - Автовыбор БД: PostgreSQL (через DATABASE_URL в Docker) или SQLite
#   - Т1: Project, Scan, Finding, BaseRule (статический анализ + /rules)
#   - Т2: FilterCriteria, TriageDecision, QualityGateEvaluator (/validate)
#   - Т3: Report, IReportExporter — JSON / HTML / SARIF (/export, /reports)
#
# Запуск локально: uvicorn Rest:app --reload --port 9000
# Запуск в Docker: docker compose up --build -d

import hashlib
import html
import json
import os
import re
from abc import ABC, abstractmethod
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Dict, Generator, List, Literal, Optional, Tuple

from fastapi import Depends, FastAPI, HTTPException, Path, Query, status
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import (
    Column,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
    func,
    text,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Session,
    relationship,
    sessionmaker,
)

# Совместимость со свежим Starlette (без StarletteDeprecationWarning)
HTTP_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)

# ---------------------------------------------------------------------------
# Настройка SQLAlchemy: PostgreSQL (Docker) или локальный SQLite
# ---------------------------------------------------------------------------

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sast_local.db")
IS_SQLITE = DATABASE_URL.startswith("sqlite")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if IS_SQLITE else {},
    pool_pre_ping=not IS_SQLITE,
)

if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _connection_record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal = sessionmaker(
    autocommit=False, autoflush=False, bind=engine
)


class Base(DeclarativeBase):
    """Базовый класс ORM-моделей SQLAlchemy."""


# ---------------------------------------------------------------------------
# ORM-модели SQLAlchemy (ЛР№1 ER -> ЛР№2 Классы -> ЛР№3 Таблицы БД)
# ---------------------------------------------------------------------------

class ProjectORM(Base):
    """Таблица проектов (сущность ПРОЕКТ, накопитель D1)."""

    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    repo_url = Column(String(500), nullable=False)
    language = Column(String(32), nullable=False)
    created_at = Column(String(64), nullable=False)

    scans = relationship(
        "ScanORM",
        back_populates="project",
        cascade="all, delete-orphan",
    )


class ScanORM(Base):
    """Таблица сканирований (сущность СКАНИРОВАНИЕ, накопитель D3)."""

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(
        Integer,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    commit_sha = Column(String(40), nullable=False)
    trigger_type = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    started_at = Column(String(64), nullable=False)
    duration_ms = Column(Integer, nullable=False)

    project = relationship("ProjectORM", back_populates="scans")
    findings = relationship(
        "FindingORM",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="FindingORM.id",
    )
    triage_audit = relationship(
        "TriageDecisionORM",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="TriageDecisionORM.id",
    )
    reports = relationship(
        "ReportORM",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="ReportORM.id",
    )


class FindingORM(Base):
    """Таблица найденных уязвимостей (сущность НАХОДКА, накопитель D3)."""

    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    file_path = Column(String(300), nullable=False)
    line = Column(Integer, nullable=False)
    column_num = Column(Integer, nullable=False)
    rule_code = Column(String(64), nullable=False, index=True)
    cwe_id = Column(String(32), nullable=False)
    severity = Column(String(16), nullable=False, index=True)
    code_snippet = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="new", index=True)
    confidence = Column(Float, nullable=False)
    fingerprint = Column(String(64), nullable=False, index=True)

    scan = relationship("ScanORM", back_populates="findings")


class TriageDecisionORM(Base):
    """Таблица журнала аудита триажа (РЕШЕНИЕ_ТРИАЖА, накопитель D4)."""

    __tablename__ = "triage_decisions"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    finding_id = Column(
        Integer,
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    old_status = Column(String(32), nullable=False)
    new_status = Column(String(32), nullable=False)
    comment = Column(Text, nullable=False)
    reviewer_login = Column(String(100), nullable=False)
    reviewer_role = Column(String(32), nullable=False)
    decided_at = Column(String(64), nullable=False)

    scan = relationship("ScanORM", back_populates="triage_audit")


class ReportORM(Base):
    """Таблица выпущенных отчётов (сущность ОТЧЁТ, накопитель D6)."""

    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    format = Column(String(16), nullable=False)
    file_name = Column(String(200), nullable=False)
    mime_type = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    generated_at = Column(String(64), nullable=False)
    comparison_json = Column(Text, nullable=True)

    scan = relationship("ScanORM", back_populates="reports")


def init_db() -> None:
    """Создаёт таблицы в БД, если они ещё не существуют."""
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    """Провайдер сессии SQLAlchemy для маршрутов FastAPI."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Инициализация приложения FastAPI (lifespan вместо устаревшего on_event)
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Создаёт таблицы БД при старте приложения."""
    init_db()
    yield


app = FastAPI(
    title="SAST Security Analyzer API",
    description=(
        "REST-интерфейс анализатора безопасности исходного кода (SAST) "
        "по моделям ЛР№1–ЛР№2 (вариант №25): SQLAlchemy + PostgreSQL, "
        "CRUD по проектам и сканированиям, фильтрация находок, настройка "
        "правил, Quality Gate (/validate) и экспорт (/export, /reports)."
    ),
    version="1.2.0",
    lifespan=lifespan,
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
    """Модель проекта в ответе API."""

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
# Преобразование ORM -> Pydantic-схемы
# ---------------------------------------------------------------------------

def _project_to_schema(obj: ProjectORM) -> Project:
    return Project(
        id=obj.id,
        name=obj.name,
        repo_url=obj.repo_url,
        language=obj.language,
        created_at=obj.created_at,
    )


def _finding_to_schema(obj: FindingORM) -> Finding:
    return Finding(
        id=obj.id,
        scan_id=obj.scan_id,
        file_path=obj.file_path,
        line=obj.line,
        column_num=obj.column_num,
        rule_code=obj.rule_code,
        cwe_id=obj.cwe_id,
        severity=obj.severity,
        code_snippet=obj.code_snippet,
        status=obj.status,
        confidence=obj.confidence,
        fingerprint=obj.fingerprint,
    )


def _scan_to_schema(obj: ScanORM) -> Scan:
    return Scan(
        id=obj.id,
        project_id=obj.project_id,
        commit_sha=obj.commit_sha,
        trigger_type=obj.trigger_type,
        status=obj.status,
        started_at=obj.started_at,
        duration_ms=obj.duration_ms,
        findings=[_finding_to_schema(f) for f in obj.findings],
        triage_audit=[
            TriageDecision(
                finding_id=t.finding_id,
                old_status=t.old_status,
                new_status=t.new_status,
                comment=t.comment,
                reviewer_login=t.reviewer_login,
                reviewer_role=t.reviewer_role,
                decided_at=t.decided_at,
            )
            for t in obj.triage_audit
        ],
    )


def _report_to_schema(obj: ReportORM) -> ReportMetadata:
    comp = json.loads(obj.comparison_json) if obj.comparison_json else None
    return ReportMetadata(
        id=obj.id,
        scan_id=obj.scan_id,
        format=obj.format,
        file_name=obj.file_name,
        mime_type=obj.mime_type,
        size_bytes=obj.size_bytes,
        generated_at=obj.generated_at,
        comparison=comp,
    )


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


def run_sast_analysis(files: List[SourceFileInput]) -> List[FindingORM]:
    """Применяет активные правила к файлам и выполняет дедупликацию (Т1)."""
    findings: List[FindingORM] = []
    seen_fingerprints = set()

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
                    FindingORM(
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
                            "version": "1.2.0",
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
# 1. Служебные маршруты (service): GET / и GET /health
# ---------------------------------------------------------------------------

@app.get("/", tags=["service"])
def root() -> dict:
    """Служебная информация о сервисе и ссылки на документацию."""
    return {
        "service": "SAST Security Analyzer API",
        "variant": 25,
        "version": "1.2.0",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", tags=["service"])
def health_check(db: Session = Depends(get_db)) -> dict:
    """Проверяет работоспособность API и подключение к БД (Docker/ЛР№4)."""
    db.execute(text("SELECT 1"))
    return {
        "status": "ok",
        "database": "sqlite" if IS_SQLITE else "postgresql",
        "projects_count": db.query(ProjectORM).count(),
        "scans_count": db.query(ScanORM).count(),
        "reports_count": db.query(ReportORM).count(),
        "active_rules_count": sum(1 for r in ACTIVE_RULES if r.is_active),
    }


# ---------------------------------------------------------------------------
# 2. CRUD для проектов (/projects) — 5 маршрутов (Т1, ФТ-01)
# ---------------------------------------------------------------------------

@app.get("/projects", response_model=List[Project], tags=["projects"])
def list_projects(db: Session = Depends(get_db)) -> List[Project]:
    """Возвращает список всех зарегистрированных проектов."""
    rows = db.query(ProjectORM).order_by(ProjectORM.id).all()
    return [_project_to_schema(p) for p in rows]


@app.post(
    "/projects",
    response_model=Project,
    status_code=status.HTTP_201_CREATED,
    tags=["projects"],
)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
) -> Project:
    """Создаёт проект с проверкой уникальности имени (409 при дубликате)."""
    dup = (
        db.query(ProjectORM)
        .filter(func.lower(ProjectORM.name) == payload.name.lower())
        .first()
    )
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Проект с именем '{payload.name}' уже существует",
        )

    project = ProjectORM(
        name=payload.name,
        repo_url=payload.repo_url,
        language=payload.language,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    return _project_to_schema(project)


@app.get("/projects/{project_id}", response_model=Project, tags=["projects"])
def get_project(
    project_id: int = Path(..., ge=1, description="ID проекта"),
    db: Session = Depends(get_db),
) -> Project:
    """Возвращает один проект по ID или 404, если проект не найден."""
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Проект с id={project_id} не найден",
        )
    return _project_to_schema(project)


@app.put("/projects/{project_id}", response_model=Project, tags=["projects"])
def update_project(
    payload: ProjectCreate,
    project_id: int = Path(..., ge=1, description="ID проекта"),
    db: Session = Depends(get_db),
) -> Project:
    """Обновляет существующий проект целиком (404 / 409)."""
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Проект с id={project_id} не найден",
        )
    dup = (
        db.query(ProjectORM)
        .filter(
            func.lower(ProjectORM.name) == payload.name.lower(),
            ProjectORM.id != project_id,
        )
        .first()
    )
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Проект с именем '{payload.name}' уже существует",
        )

    project.name = payload.name
    project.repo_url = payload.repo_url
    project.language = payload.language
    db.commit()
    db.refresh(project)
    return _project_to_schema(project)


@app.delete("/projects/{project_id}", tags=["projects"])
def delete_project(
    project_id: int = Path(..., ge=1, description="ID проекта"),
    db: Session = Depends(get_db),
) -> dict:
    """Удаляет проект и каскадно удаляет его сканирования и отчёты (404)."""
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Проект с id={project_id} не найден",
        )
    scans_cnt = len(project.scans)
    reports_cnt = sum(len(s.reports) for s in project.scans)
    db.delete(project)
    db.commit()
    return {
        "message": f"Проект id={project_id} удалён",
        "deleted_scans": scans_cnt,
        "deleted_reports": reports_cnt,
    }


# ---------------------------------------------------------------------------
# 3. CRUD для сканирований и фильтрация находок (/scans) — Т1 и Т2
# ---------------------------------------------------------------------------

@app.get("/scans", response_model=List[Scan], tags=["scans"])
def list_scans(
    project_id: Optional[int] = Query(
        default=None, ge=1, description="Фильтр по ID проекта"
    ),
    db: Session = Depends(get_db),
) -> List[Scan]:
    """Возвращает список сканирований с опциональной фильтрацией по проекту."""
    query = db.query(ScanORM).order_by(ScanORM.id)
    if project_id is not None:
        query = query.filter(ScanORM.project_id == project_id)
    return [_scan_to_schema(s) for s in query.all()]


@app.post(
    "/scans",
    response_model=Scan,
    status_code=status.HTTP_201_CREATED,
    tags=["scans"],
)
def create_scan(
    payload: ScanCreate,
    db: Session = Depends(get_db),
) -> Scan:
    """Запускает SAST-сканирование файлов проекта (422 если project_id нет)."""
    project = db.get(ProjectORM, payload.project_id)
    if project is None:
        raise HTTPException(
            status_code=HTTP_422,
            detail=f"Проект с id={payload.project_id} не существует",
        )

    started = datetime.now(timezone.utc)
    finding_rows = run_sast_analysis(payload.files)
    duration_ms = max(
        1, int((datetime.now(timezone.utc) - started).total_seconds() * 1000)
    )

    scan = ScanORM(
        project_id=payload.project_id,
        commit_sha=payload.commit_sha,
        trigger_type=payload.trigger_type,
        status="completed",
        started_at=started.isoformat(),
        duration_ms=duration_ms,
        findings=finding_rows,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return _scan_to_schema(scan)


@app.get("/scans/{scan_id}", response_model=Scan, tags=["scans"])
def get_scan(
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
    db: Session = Depends(get_db),
) -> Scan:
    """Возвращает результаты одного сканирования с находками (404)."""
    scan = db.get(ScanORM, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )
    return _scan_to_schema(scan)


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
    db: Session = Depends(get_db),
) -> List[Finding]:
    """Фильтрует находки сканирования (Т2, ФТ-09, FilterCriteria)."""
    scan = db.get(ScanORM, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )

    query = (
        db.query(FindingORM)
        .filter(FindingORM.scan_id == scan_id)
        .order_by(FindingORM.id)
    )
    if severity is not None:
        query = query.filter(FindingORM.severity == severity)
    if file_path is not None:
        query = query.filter(FindingORM.file_path.contains(file_path))
    if rule_code is not None:
        query = query.filter(FindingORM.rule_code == rule_code)
    if finding_status is not None:
        query = query.filter(FindingORM.status == finding_status)
    return [_finding_to_schema(f) for f in query.all()]


@app.put("/scans/{scan_id}", response_model=Scan, tags=["scans"])
def update_scan(
    payload: ScanUpdate,
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
    db: Session = Depends(get_db),
) -> Scan:
    """Атомарно обновляет сканирование и применяет решения триажа (Т2)."""
    scan = db.get(ScanORM, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )

    findings_by_id = {f.id: f for f in scan.findings}
    validated: List[Tuple[FindingORM, FindingTriageUpdate]] = []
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

    if payload.commit_sha is not None:
        scan.commit_sha = payload.commit_sha

    for finding, upd in validated:
        decision = TriageDecisionORM(
            scan_id=scan.id,
            finding_id=finding.id,
            old_status=finding.status,
            new_status=upd.new_status,
            comment=upd.comment,
            reviewer_login=upd.reviewer_login,
            reviewer_role=upd.reviewer_role,
            decided_at=datetime.now(timezone.utc).isoformat(),
        )
        finding.status = upd.new_status
        db.add(decision)

    db.commit()
    db.refresh(scan)
    return _scan_to_schema(scan)


@app.delete("/scans/{scan_id}", tags=["scans"])
def delete_scan(
    scan_id: int = Path(..., ge=1, description="ID сканирования"),
    db: Session = Depends(get_db),
) -> dict:
    """Удаляет сканирование и связанные с ним отчёты (404)."""
    scan = db.get(ScanORM, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={scan_id} не найдено",
        )
    reports_cnt = len(scan.reports)
    db.delete(scan)
    db.commit()
    return {
        "message": f"Сканирование id={scan_id} удалено",
        "deleted_reports": reports_cnt,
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
def validate_scan(
    req: ValidateRequest,
    db: Session = Depends(get_db),
) -> ValidateResponse:
    """Проверяет порог Quality Gate для CI/CD (Т2, ФТ-14)."""
    scan = db.get(ScanORM, req.scan_id)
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
def export_report(
    req: ExportRequest,
    db: Session = Depends(get_db),
) -> ExportResponse:
    """Формирует, сохраняет в БД и экспортирует отчёт JSON/HTML/SARIF (Т3)."""
    scan_orm = db.get(ScanORM, req.scan_id)
    if scan_orm is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Сканирование с id={req.scan_id} не найдено",
        )

    scan = _scan_to_schema(scan_orm)
    comparison: Optional[Dict[str, int]] = None
    if req.base_scan_id is not None:
        base_orm = db.get(ScanORM, req.base_scan_id)
        if base_orm is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"Базовое сканирование id={req.base_scan_id} не найдено"
                ),
            )
        if base_orm.project_id != scan_orm.project_id:
            raise HTTPException(
                status_code=HTTP_422,
                detail=(
                    "Нельзя сравнивать сканирования разных проектов "
                    f"({scan_orm.project_id} и {base_orm.project_id})"
                ),
            )
        comparison = compare_scans(scan, _scan_to_schema(base_orm))

    exporter = EXPORTERS[req.format]
    content = exporter.export(scan, comparison)
    file_name = f"sast_report_scan_{scan.id}.{exporter.extension}"
    size_bytes = len(content.encode("utf-8"))
    generated_at = datetime.now(timezone.utc).isoformat()

    report_orm = ReportORM(
        scan_id=scan.id,
        format=req.format,
        file_name=file_name,
        mime_type=exporter.mime_type,
        size_bytes=size_bytes,
        generated_at=generated_at,
        comparison_json=json.dumps(comparison) if comparison else None,
    )
    db.add(report_orm)
    db.commit()
    db.refresh(report_orm)

    return ExportResponse(
        id=report_orm.id,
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
    db: Session = Depends(get_db),
) -> List[ReportMetadata]:
    """Возвращает историю сформированных отчётов (накопитель D6)."""
    query = db.query(ReportORM).order_by(ReportORM.id)
    if scan_id is not None:
        query = query.filter(ReportORM.scan_id == scan_id)
    return [_report_to_schema(r) for r in query.all()]
