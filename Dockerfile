FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js ./
COPY serpro.js ./
COPY serpro-mount.js ./
ENV PORT=8080
EXPOSE 8080
CMD ["node","-r","./serpro-mount.js","server.js"]
