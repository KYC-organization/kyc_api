FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create a dedicated non-root user for runtime isolation.
RUN addgroup --system sikaid \
    && adduser --system --ingroup sikaid sikaid

COPY requirements.txt ./
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

COPY manage.py pyproject.toml ./
COPY config ./config
COPY apps ./apps

RUN mkdir -p /app/private_storage /app/staticfiles \
    && chown -R sikaid:sikaid /app

USER sikaid

EXPOSE 8000

CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
