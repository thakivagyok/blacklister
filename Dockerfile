# Stage 1: Base image with Node.js and pnpm
FROM node:22 AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN corepack enable pnpm

WORKDIR /app

# Stage 2: Install production dependencies
FROM base AS prod-deps
COPY package.json pnpm-lock.yaml ./
# Copy prisma schema for generating client during prod-deps install if needed by hooks
COPY prisma ./prisma
RUN --mount=type=cache,id=pnpm,target=/pnpm/store pnpm install --prod --frozen-lockfile

# Stage 3: Build the application
FROM base AS build

WORKDIR /app

COPY package.json pnpm-lock.yaml ./
COPY prisma ./prisma
# Copy all source files for the build
COPY src ./src
# Copy tsconfig files needed for the build
COPY tsconfig.json ./tsconfig.json
COPY tsconfig.build.json ./tsconfig.build.json
# Copy nest-cli.json if it influences the build
COPY nest-cli.json ./nest-cli.json

RUN --mount=type=cache,id=pnpm,target=/pnpm/store pnpm install --frozen-lockfile
RUN pnpm prisma generate
RUN pnpm run build

# Stage 4: Final production image
FROM base
ENV NODE_ENV=production

WORKDIR /app

# Copy production node_modules
COPY --from=prod-deps /app/node_modules /app/node_modules
COPY --from=build /app/node_modules/.prisma /app/node_modules/.prisma
# Copy prisma schema and migration files for runtime migrations
COPY --from=build /app/prisma /app/prisma
# Copy compiled application
COPY --from=build /app/dist/ ./dist/
# Copy package.json and pnpm-lock.yaml for pnpm to be able to run scripts like start:prod
COPY package.json pnpm-lock.yaml ./

EXPOSE 3000

# Run migrations and then start the application
# Using sh -c allows us to run multiple commands
CMD ["sh", "-c", "pnpm prisma migrate deploy && pnpm run start:prod"]