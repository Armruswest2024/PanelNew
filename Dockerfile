FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATABASE_PATH=/app/data/panel.db
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY install_platega_sdk.py .
RUN python install_platega_sdk.py
COPY panel ./panel
RUN mkdir /app/data
EXPOSE 8000
CMD ["uvicorn", "panel.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-access-log"]
