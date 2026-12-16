FROM python:3.12-alpine
WORKDIR /app
COPY app.py ./
EXPOSE 8080
USER 1000
CMD ["python", "-u", "app.py"]
