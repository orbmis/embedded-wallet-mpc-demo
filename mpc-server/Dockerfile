FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install
COPY migrations ./migrations
COPY src ./src
ENV NODE_ENV=production
CMD ["node", "--import", "tsx/esm", "src/index.ts"]
