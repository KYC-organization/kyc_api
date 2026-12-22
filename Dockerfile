FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Crée un utilisateur non-root dédié pour l'isolation à l'exécution.
RUN addgroup --system sikaid \
    && adduser --system --ingroup sikaid sikaid

ARG INSTALL_DEV=false

COPY requirements.txt requirements-dev.txt ./
RUN pip install --upgrade pip \
    && if [ "$INSTALL_DEV" = "true" ]; then \
        pip install -r requirements-dev.txt; \
    else \
        pip install -r requirements.txt; \
    fi

COPY manage.py pyproject.toml ./
COPY config ./config
COPY apps ./apps

RUN mkdir -p /app/private_storage /app/staticfiles \
    && chown -R sikaid:sikaid /app

USER sikaid

EXPOSE 8000

CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
