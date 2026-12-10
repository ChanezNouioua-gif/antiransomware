
FROM node:22-alpine

WORKDIR /app

# Copy dependency files
COPY package*.json ./

# Install dependencies
RUN npm ci

# Copy application source
COPY . .

# Build arguments
ARG API_BASE_URL
ENV API_BASE_URL=$API_BASE_URL

# Build Next.js
ENV NODE_ENV=production
RUN npm run build

# Render supplies PORT at runtime.
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

EXPOSE 3000

# Start production server on Render's dynamic port.
CMD ["sh", "-c", "npm start -- -p ${PORT:-3000}"]