FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app.py lab_pg.py lab_cache.py cache.conf ./
RUN useradd --system --uid 10001 --no-create-home lab_dev

USER lab_dev
EXPOSE 8080
CMD ["python3", "app.py"]
