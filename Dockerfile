# Supply a verified immutable Python 3.12+ image digest for a release build.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm
FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /build
COPY requirements.lock requirements-runtime.lock ./
RUN python -m venv /opt/build-env && /opt/build-env/bin/pip install --require-hashes -r requirements.lock
COPY packages/contracts ./packages/contracts
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN /opt/build-env/bin/python -m build --no-isolation --wheel --outdir /wheels ./packages/contracts \
    && /opt/build-env/bin/python -m build --no-isolation --wheel --outdir /wheels . \
    && python -m venv /opt/authorization \
    && /opt/authorization/bin/pip install --require-hashes -r requirements-runtime.lock \
    && /opt/authorization/bin/pip install --no-deps --no-index /wheels/*.whl

FROM ${PYTHON_IMAGE} AS runtime
ENV PATH=/opt/authorization/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 authorization && useradd --uid 10001 --gid authorization --no-create-home authorization
COPY --from=build /opt/authorization /opt/authorization
USER 10001:10001
WORKDIR /opt/authorization
EXPOSE 8080
ENTRYPOINT ["continuum-auth"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
