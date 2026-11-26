FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /srv/simulation
COPY requirements.txt .
RUN pip install --no-cache-dir --requirement requirements.txt \
    && useradd --system --uid 10003 --no-create-home simulator
COPY --chown=10003:10003 auth_matrix.py run.py ./
USER 10003:10003
CMD ["python3", "run.py"]

