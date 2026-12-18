FROM python:3.12-slim
WORKDIR /app
COPY deploy_verify ./deploy_verify
COPY pyproject.toml README.md LICENSE ./
RUN pip install --no-cache-dir . && useradd --create-home app
USER app
ENV PORT=8000 HOST=0.0.0.0
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz')" || exit 1
CMD ["deploy-verify-mcp-http"]
