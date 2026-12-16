FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
RUN node --check server.js
ENV NODE_ENV=production
EXPOSE 8080
USER 1000
CMD ["node", "server.js"]
