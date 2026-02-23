FROM python:3.11-slim AS base

LABEL maintainer="Corey Wade <coreywade.ccie@gmail.com>"
LABEL description="SASEGuard - AI-enhanced SASE policy analyzer"

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ src/

RUN pip install --no-cache-dir .

ENTRYPOINT ["saseguard"]
CMD ["--help"]
