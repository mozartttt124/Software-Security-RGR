FROM node:20-alpine
WORKDIR /tests
COPY package*.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY . .
USER node
CMD ["npm", "test"]
