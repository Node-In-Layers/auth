FROM node:22-slim
WORKDIR /app
COPY dist ./dist
COPY test-mcp-server ./test-mcp-server
WORKDIR /app/test-mcp-server
RUN npm ci --no-audit --no-fund
EXPOSE 3000
CMD ["node_modules/.bin/tsx", "bin/mcp_server.mts", "cucumber"]
