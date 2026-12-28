FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip ca-certificates bubblewrap iproute2 \
        openssl curl wget git util-linux
RUN pip install --no-cache-dir --break-system-packages httpx scipy pytest pytest-xdist agentdojo==0.1.35 \
    && ln -sf /usr/bin/python3 /usr/local/bin/python
WORKDIR /suite
COPY . .
CMD ["python", "-m", "pytest", "-q", "-n", "4", "tests"]
