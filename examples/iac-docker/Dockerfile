FROM node:20-alpine

WORKDIR /app

# 1. Hardcoded secret embedded in Docker image layer (SEC-IAC-002)
ENV API_SECRET=prod_token_987654321

# 2. Remote unverified ADD instruction (SEC-IAC-003)
ADD https://example.com/app.tar.gz /app/

# 3. Remote script piped directly into shell (SEC-IAC-005)
RUN curl -fsSL https://example.com/install.sh | bash

COPY . /app

# 4. Runtime CMD with no non-root USER (SEC-IAC-001 -> line 2)
CMD ["node", "server.js"]
