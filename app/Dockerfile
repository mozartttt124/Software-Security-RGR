# Fix T-19: Node.js 12 (EOL з 04.2022) замінено на підтримувану LTS-гілку,
# встановлення строго за package-lock.json, без dev-залежностей.
FROM node:20-alpine
WORKDIR /home/node/app
COPY --chown=node:node package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY --chown=node:node . .
USER node
EXPOSE 4000
CMD ["npm", "start"]
