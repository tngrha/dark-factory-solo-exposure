FROM python:3.11-slim
WORKDIR /app
COPY app.py /app/app.py
ENV DATA_DIR=/data
RUN mkdir -p /data
EXPOSE 8080
CMD ["python3", "/app/app.py"]
