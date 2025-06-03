# Blacklister - IP Monitoring Application

Blacklister is an application designed to monitor IP addresses and ranges against Real-time Blackhole Lists (RBLs). It provides scheduled scans, a Just-In-Time (JIT) API for on-demand checks, and notifications for changes in IP listing status.

## Key Features

* Scheduled monitoring of configured IP addresses and CIDR ranges.
* Flexible RBL checking based on configurable "Interpretation Profiles".
* JIT API endpoint for on-demand IP blacklist checks.
* Notifications for newly listed or cleared IPs (configurable via Notifme, e.g., Email, Slack).
* Persistence of blacklist status and history using Prisma with SQLite.

## Detailed Documentation

For more detailed information, please refer to:

* **[Usage Guide (docs/usage-guide.md)](docs/usage-guide.md):** Comprehensive instructions on installation, configuration (local and Docker), and running the application.
* **[Implementation Guide (docs/implementation-guide.md)](docs/implementation-guide.md):** In-depth details on RBL resolver strategies and RBL profiles for developers.

## Prerequisites

* Node.js (LTS version recommended, e.g., v18, v20)
* pnpm (This project uses pnpm for package management)

## Installation

1. Clone the repository:

    ```bash
    git clone <repository-url>
    cd blacklister
    ```

2. Install dependencies:

    ```bash
    pnpm install
    ```

## Configuration

For detailed configuration instructions, including running with Docker, please see the [Usage Guide (docs/usage-guide.md)](docs/usage-guide.md).

1. **Environment Variables:**
    Copy the [`.env.example`](.env.example) file to a new file named `.env`:

    ```bash
    cp .env.example .env
    ```

    Then, edit the `.env` file to set your specific configurations. At a minimum, you **must** set the `API_KEY`. Other variables have defaults but should be reviewed.

    Key environment variables include:
    * `API_KEY`: Your secret API key for accessing the JIT API. **This is mandatory.**
    * `PORT`: Port the application will run on.
    * `DNS_SERVERS`: Comma-separated list of DNS servers to use for RBL lookups.
    * `SCAN_CRON_PATTERN`: Cron pattern for scheduled IP scans.
    * `MONITORED_IPS`: (Recommended) A comma-separated list of IP addresses or CIDR ranges (e.g., `1.2.3.4,192.168.0.0/24`). This variable is the **sole source** for IPs to be monitored by scheduled scans. If this variable is not set or is empty, no IPs will be monitored.
    * `RBL_DOMAINS_TO_USE`: (Optional) A comma-separated list of RBL domain names (e.g., `zen.spamhaus.org,b.barracudacentral.org`). If set, only these specified RBLs (which must have predefined profiles in `src/config/rbl-profiles.config.ts`) will be active. If not set or empty, all RBL profiles predefined in `src/config/rbl-profiles.config.ts` will be used.
    * `THROTTLER_WHITELISTED_IPS`: (Optional) A comma-separated list of IP addresses (e.g., `127.0.0.1,::1,192.168.1.100`) that should bypass the API rate limiter. If not set or empty, no IPs are whitelisted.
    * `NOTIFME_EMAIL_SMTP_HOST`, `NOTIFME_EMAIL_SMTP_USER`, etc.: Credentials for email notifications if used.

2. **Monitored IPs (`src/config/monitored-ips.config.ts`):**
    The IP addresses and CIDR ranges to be monitored by scheduled scans **must** be provided via the `MONITORED_IPS` environment variable. The `src/config/monitored-ips.config.ts` file defines the configuration structure but does not provide a default list of IPs. If `MONITORED_IPS` is not set or is empty, the application will run, but no IPs will be actively monitored by the scheduler.

3. **RBL Profiles (`src/config/rbl-profiles.config.ts`):**
    This file contains a comprehensive list of predefined RBL profiles, each with specific query and interpretation rules for different RBL services. The `RBL_DOMAINS_TO_USE` environment variable allows you to activate a subset of these predefined profiles. Refer to this file to see all available RBLs and their configurations.

## Running the Application

For detailed instructions on running the application locally and with Docker, refer to the [Usage Guide (docs/usage-guide.md)](docs/usage-guide.md).

* **Development Mode (with auto-reloading):**

    ```bash
    pnpm start:dev
    ```

* **Production Mode:**
    First, build the application:

    ```bash
    pnpm build
    ```

    Then, run the built application:

    ```bash
    pnpm start:prod
    ```

* **Debugging Mode:**

    ```bash
    pnpm start:debug
    ```

## Running Tests

* **Run all tests (unit and integration):**

    ```bash
    pnpm test
    ```

* **Run tests with coverage report:**

    ```bash
    pnpm test:cov
    ```

* **Run end-to-end (e2e) tests:**

    ```bash
    pnpm test:e2e
    ```

## API Usage

The JIT (Just-In-Time) API allows for on-demand blacklist checks.

* **Endpoint:** `GET /api/v1/blacklist-check`
* **Query Parameter:** `ip=<ip_address>` (e.g., `?ip=1.2.3.4`)
* **Authentication:** Requires an API key sent in the `X-API-Key` HTTP header. The key must match the `API_KEY` environment variable.

Example request using cURL:

```bash
curl -H "X-API-Key: your_secret_api_key_here" "http://localhost:3000/api/v1/blacklist-check?ip=8.8.8.8"
```

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please see the (forthcoming) `CONTRIBUTING.md` for guidelines. For now, please ensure any code contributions adhere to the existing linting and formatting standards (`pnpm lint` and `pnpm format`).
