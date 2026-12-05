FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json tsup.config.ts ./
COPY src ./src
COPY rules/built-in ./rules/built-in
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=builder /app/dist ./dist
COPY rules/built-in/default-config.yml rules/built-in/security.yml rules/built-in/quality.yml rules/built-in/operations.yml ./rules/built-in/
COPY LICENSE NOTICE README.md ./
RUN chown -R node:node /app
USER node
ENTRYPOINT ["node", "/app/dist/bin/deepscan.js"]
CMD ["--help"]
