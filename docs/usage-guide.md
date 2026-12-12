> **Legacy document.** This guide describes the original NestJS/TypeScript implementation, which is being replaced by the Rust rewrite (see [docs/rust-rewrite-plan.md](rust-rewrite-plan.md) and the [README](../README.md)). It stays here until the cutover and is removed with the TypeScript code.

# Usage Guide - Blacklister IP Monitoring Application

This guide provides detailed instructions on how to install, configure, and run the Blacklister application, both locally and using Docker.

## Table of Contents

- [Running the Application Locally](#running-the-application-locally)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Configuration](#configuration)
    - [Environment Variables](#environment-variables)
    - [Monitored IPs](#monitored-ips)
    - [RBL Profiles](#rbl-profiles)
  - [Running the Application](#running-the-application)
    - [Development Mode](#development-mode)
    - [Production Mode](#production-mode)
    - [Debugging Mode](#debugging-mode)
  - [Running Tests](#running-tests)
- [Running the Application with Docker](#running-the-application-with-docker)
  - [Prerequisites](#docker-prerequisites)
  - [Setup](#docker-setup)
  - [Building and Running](#building-and-running-with-docker)
  - [Environment Variables with Docker](#environment-variables-with-docker)
  - [Unbound DNS Service](#unbound-dns-service)
  - [Data Persistence](#data-persistence)
  - [Viewing Logs](#viewing-docker-logs)
- [API Usage](#api-usage)

## Running the Application Locally

### Prerequisites

- Node.js (LTS version recommended, e.g., v18, v20)
- pnpm (This project uses pnpm for package management)
- Access to DNS servers (either public or your own, like Unbound)

### Installation

1. Clone the repository:

    ```bash
    git clone <repository-url>
    cd blacklister
    ```

2. Install dependencies:

    ```bash
    pnpm install
    ```

### Configuration

Configuration is primarily managed through environment variables and specific configuration files.

#### Environment Variables

1. Copy the [`.env.example`](../.env.example) file to a new file named `.env`:

    ```bash
    cp .env.example .env
    ```

2. Edit the `.env` file to set your specific configurations.

    **Key environment variables:**
    - `API_KEY`: **Mandatory.** Your secret API key for accessing the JIT API. The application will not start without this.
    - `PORT`: Port the application will run on (default: `3000`).
    - `DNS_SERVERS`: Comma-separated list of DNS server IP addresses to use for RBL lookups (e.g., `1.1.1.1,8.8.8.8`).
    - `SCAN_CRON_PATTERN`: Cron pattern for scheduled IP scans (default: `0 */4 * * *` - every 4 hours).
    - `MONITORED_IPS`: A comma-separated list of IP addresses or CIDR ranges (e.g., `1.2.3.4,192.168.0.0/24`). This variable is the **sole source** for IPs to be monitored by scheduled scans. If this variable is not set or is empty, no IPs will be monitored by the scheduler.
    - `RBL_DOMAINS_TO_USE`: (Optional) A comma-separated list of RBL domain names (e.g., `zen.spamhaus.org,b.barracudacentral.org`). If set, only these specified RBLs (which must have predefined profiles in `src/config/rbl-profiles.config.ts`) will be active. If not set or empty, all RBL profiles predefined in `src/config/rbl-profiles.config.ts` will be used.
    - `THROTTLER_WHITELISTED_IPS`: (Optional) A comma-separated list of IP addresses (e.g., `127.0.0.1,::1,192.168.1.100`) that should bypass the API rate limiter. If not set or empty, no IPs are whitelisted.
    - `DATABASE_URL`: Connection string for the Prisma database (default: `file:./dev.db` for SQLite).
    - Notification settings (e.g., `NOTIFME_EMAIL_SMTP_HOST`, `NOTIFME_EMAIL_SMTP_USER`, etc.): Credentials for notification channels if used. Review [`.env.example`](../.env.example) for all available options.

#### Monitored IPs

As mentioned above, the IP addresses and CIDR ranges to be monitored by scheduled scans **must** be provided via the `MONITORED_IPS` environment variable. The [`src/config/monitored-ips.config.ts`](../src/config/monitored-ips.config.ts) file defines the configuration structure but does not provide a default list of IPs.

#### RBL Profiles

The [`src/config/rbl-profiles.config.ts`](../src/config/rbl-profiles.config.ts) file contains a comprehensive list of predefined RBL profiles. The `RBL_DOMAINS_TO_USE` environment variable allows you to activate a subset of these. Refer to this file and the `src/config/rbl-profiles/overrides/` directory to see all available RBLs and their configurations.

### Running the Application

#### Development Mode

With auto-reloading on file changes:

```bash
pnpm start:dev
```

#### Production Mode

First, build the application:

```bash
pnpm build
```

Then, run the built application:

```bash
pnpm start:prod
```

#### Debugging Mode

To run with the Node.js inspector enabled:

```bash
pnpm start:debug
```

### Running Tests

- Run all tests (unit and integration):

    ```bash
    pnpm test
    ```

- Run tests with coverage report:

    ```bash
    pnpm test:cov
    ```

- Run end-to-end (e2e) tests:

    ```bash
    pnpm test:e2e
    ```

## Running the Application with Docker

The application can be easily run using Docker and Docker Compose, which also includes an Unbound DNS resolver service for isolated DNS queries.

### Docker Prerequisites

- Docker Engine
- Docker Compose

### Docker Setup

The Docker setup is defined in the [`Dockerfile`](../Dockerfile) and [`docker-compose.yml`](../docker-compose.yml) files.

1. Ensure you have an `.env` file configured as described in the [local configuration section](#environment-variables), especially the `API_KEY`. The `docker-compose.yml` file is set up to pass these environment variables to the application container.

### Building and Running with Docker

1. **Build the Docker images:**
    From the project root directory:

    ```bash
    docker-compose build
    ```

2. **Run the application and Unbound DNS service:**

    ```bash
    docker-compose up
    ```

    To run in detached mode (in the background):

    ```bash
    docker-compose up -d
    ```

3. **Stopping the services:**
    If running in the foreground, press `Ctrl+C`. If running in detached mode:

    ```bash
    docker-compose down
    ```

### Environment Variables with Docker

The `blacklister` service in [`docker-compose.yml`](../docker-compose.yml) is configured with `env_file: - .env`. This means it will load variables from your `.env` file located in the project root.

### Unbound DNS Service

The [`docker-compose.yml`](../docker-compose.yml) file defines an `unbound` service:

- It uses the `mvance/unbound:latest` image.
- It's configured with a static IP address (`172.28.0.53`) on the internal `blacklister_net` network.
- The `blacklister` application service is automatically configured to use this Unbound instance via an environment variable override in `docker-compose.yml`:

    ```yaml
    environment:
      DNS_SERVERS: 172.28.0.53
    ```

    This ensures that DNS queries made by the application within the Docker environment are routed through its dedicated Unbound resolver.

### Data Persistence

The SQLite database (`dev.db`) and Prisma migrations are persisted outside the Docker container. The `docker-compose.yml` file includes a volume mount:

```yaml
volumes:
  - ./prisma:/app/prisma # Mount the prisma directory to persist the db
```

This maps the `./prisma` directory on your host machine to `/app/prisma` inside the `blacklister` container. Any database changes will be saved in your local `./prisma` directory.

### Viewing Docker Logs

To view the logs from the running services:

```bash
docker-compose logs
```

To follow the logs in real-time:

```bash
docker-compose logs -f
```

To view logs for a specific service (e.g., `blacklister`):

```bash
docker-compose logs -f blacklister
```

## API Usage

The JIT (Just-In-Time) API allows for on-demand blacklist checks.

- **Endpoint:** `GET /api/v1/blacklist-check`
- **Query Parameter:** `ip=<ip_address>` (e.g., `?ip=1.2.3.4`)
- **Authentication:** Requires an API key sent in the `X-API-Key` HTTP header. The key must match the `API_KEY` environment variable.

**Example request using cURL:**

```bash
curl -H "X-API-Key: your_secret_api_key_here" "http://localhost:3000/api/v1/blacklist-check?ip=8.8.8.8"
```

If you've changed the `PORT` in your `.env` file, adjust the port in the URL accordingly.
