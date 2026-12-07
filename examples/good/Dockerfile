FROM python:3.12-slim AS build
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir fastapi==0.115.5

FROM python:3.12-slim
COPY --from=build /opt/venv /opt/venv
RUN useradd --uid 10001 --no-create-home app
USER 10001
HEALTHCHECK CMD python -c "print('ok')"
CMD ["/opt/venv/bin/python", "-m", "http.server"]
