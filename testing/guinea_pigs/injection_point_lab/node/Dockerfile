FROM node:22-slim
WORKDIR /srv
COPY package.json /srv/
RUN npm install --omit=dev --no-audit --no-fund --silent
COPY server.js /srv/
EXPOSE 80
CMD ["node", "/srv/server.js"]
