# Nimbus in a container. Build it yourself (`docker build -t nimbus .`); CI builds this image but never pushes it.
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/work nimbus fix --findings ...
# The paths you pass must be inside the mounted directory (the workspace rule); nothing else is read or written.
# The base image is pinned by digest and the dependencies by hash (requirements/*.txt); Dependabot updates both.

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build

ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /src
RUN python -m venv /opt/nimbus
COPY requirements/runtime.txt requirements/build.txt requirements/
RUN /opt/nimbus/bin/pip install --require-hashes --only-binary=:all: \
      -r requirements/runtime.txt -r requirements/build.txt
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN /opt/nimbus/bin/pip install --no-deps --no-build-isolation . \
    && /opt/nimbus/bin/pip uninstall --yes setuptools

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG NIMBUS_VERSION=unknown
LABEL org.opencontainers.image.title="Nimbus" \
      org.opencontainers.image.description="Drop-in Terraform remediation proposals and migration guides from Prowler findings" \
      org.opencontainers.image.version="${NIMBUS_VERSION}" \
      org.opencontainers.image.authors="Vaibhav Shankar Mishra" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/vaibhavs-mishra/nimbus" \
      org.opencontainers.image.url="https://vaibhavs-mishra.github.io/nimbus/" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12-slim"

ENV PYTHONDONTWRITEBYTECODE=1 PATH=/opt/nimbus/bin:$PATH

COPY --from=build /opt/nimbus /opt/nimbus
RUN useradd --create-home --uid 10001 nimbus
USER nimbus
WORKDIR /work
ENTRYPOINT ["nimbus"]
CMD ["--help"]
