FROM python:3.12-slim
WORKDIR /app
COPY index.html server.py /app/
ENV DATA_DIR=/data
RUN mkdir -p /data
EXPOSE 3000
CMD ["python3", "/app/server.py"]
