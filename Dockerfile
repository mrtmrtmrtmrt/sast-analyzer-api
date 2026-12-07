# Многоступенчатый Dockerfile для варианта №25 «Анализатор безопасности (SAST)»
# Stage 1: сборка и установка зависимостей в изолированное окружение
FROM python:3.12-slim AS builder

WORKDIR /build

# Сначала копируем только requirements.txt для кэширования слоя pip install
COPY requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# Stage 2: финальный минимальный образ для запуска приложения
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Запуск от непривилегированного пользователя (безопасность)
RUN adduser --disabled-password --gecos "" appuser

COPY --from=builder /opt/venv /opt/venv
COPY Rest.py .

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

CMD ["uvicorn", "Rest:app", "--host", "0.0.0.0", "--port", "8000"]
