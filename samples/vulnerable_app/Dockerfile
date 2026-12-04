FROM python:latest
ADD https://example.test/tools.tar.gz /tmp/tools.tar.gz
ENV DB_PASSWORD=sample-password-123
COPY . /app
WORKDIR /app
CMD ["python", "app.py"]
