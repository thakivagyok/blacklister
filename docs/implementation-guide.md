> **Legacy document.** This guide describes the original NestJS/TypeScript implementation, which is being replaced by the Rust rewrite (see [docs/rust-rewrite-plan.md](rust-rewrite-plan.md) and the [README](../README.md)). It stays here until the cutover and is removed with the TypeScript code.

# Implementation Guide - Blacklister IP Monitoring Application

This guide provides a deeper dive into specific implementation details of the Blacklister application, focusing on RBL (Real-time Blackhole List) resolver strategies and RBL profiles. This is intended for developers looking to understand or extend these core functionalities.

## Table of Contents

- [RBL Resolver Strategies (`src/rbl/strategies`)](#rbl-resolver-strategies-srcrblstrategies)
  - [Purpose](#purpose)
  - [Interface: `IDnsResolverStrategy`](#interface-idnsresolverstrategy)
  - [Existing Strategies](#existing-strategies)
    - [`FailoverStrategy`](#failoverstrategy)
    - [`RoundRobinStrategy`](#roundrobinstrategy)
  - [Adding a New DNS Resolver Strategy](#adding-a-new-dns-resolver-strategy)
- [RBL Profiles (`src/config/rbl-profiles`)](#rbl-profiles-srcconfigrbl-profiles)
  - [Concept and Role](#concept-and-role)
  - [Profile Structure](#profile-structure)
  - [Adding a New RBL Profile](#adding-a-new-rbl-profile)
  - [Overrides Directory (`src/config/rbl-profiles/overrides/`)](#overrides-directory-srcconfigrbl-profilesoverrides)
  - [Filtering Profiles with `RBL_DOMAINS_TO_USE`](#filtering-profiles-with-rbl_domains_to_use)

## RBL Resolver Strategies (`src/rbl/strategies`)

### Purpose

DNS resolver strategies define the logic for how the application queries DNS servers when checking an IP address against an RBL. Different strategies can be employed to handle aspects like DNS server availability, load distribution, and retry mechanisms. The choice of strategy can impact the reliability and performance of RBL checks.

### Interface: `IDnsResolverStrategy`

All DNS resolver strategies must implement the [`IDnsResolverStrategy`](../src/rbl/strategies/dns-resolver-strategy.interface.ts) interface. This ensures a consistent contract for the `RblService` to use when performing DNS lookups.

**Path:** [`src/rbl/strategies/dns-resolver-strategy.interface.ts`](../src/rbl/strategies/dns-resolver-strategy.interface.ts)

**Key Definition:**

```typescript
export interface IDnsResolverStrategy {
  resolve(
    hostname: string,
    recordType: DnsRecordType,
    dnsServers: string[],
    clientTimeoutMs: number,
    maxAttempts: number, // Max attempts for this strategy with the given set of servers
    logger: Logger,
    roundRobinStartIndex?: number, // Optional: For strategies like RoundRobin
  ): Promise<string[] | string[][]>; // Returns empty array for "not found", throws for other errors.
}
```

**Parameters:**

- `hostname`: The hostname to resolve (e.g., `2.0.0.127.zen.spamhaus.org`).
- `recordType`: The DNS record type to query (e.g., `A`, `TXT`) from [`DnsRecordType`](../src/rbl/enums/dns-record-type.enum.ts).
- `dnsServers`: An array of DNS server IP addresses to use for the resolution attempt.
- `clientTimeoutMs`: Timeout in milliseconds for a single DNS query to a server.
- `maxAttempts`: The maximum number of attempts the strategy should make using the provided `dnsServers`. For `FailoverStrategy`, this means trying up to `maxAttempts` servers from the list. For `RoundRobinStrategy`, this means making up to `maxAttempts` queries, cycling through servers.
- `logger`: An instance of `Logger` for logging messages.
- `roundRobinStartIndex` (optional): Used by strategies like `RoundRobinStrategy` to maintain a starting point for server selection across multiple RBL checks for different IPs, allowing for better distribution. The `RblService` manages the global index.

**Return Value:**

- `Promise<string[] | string[][]>`:
  - Resolves to an array of strings (e.g., for A records `['127.0.0.2']`) or an array of string arrays (e.g., for TXT records `[['"Threat Type A"'], ['"Threat Type B"']]`) if the DNS query is successful and records are found.
  - Resolves to an empty array (`[]`) if the DNS query definitively indicates the record was not found (e.g., `NXDOMAIN`, `ENOTFOUND`, `ENODATA` from the *last* attempt if all attempts result in such errors).
  - Rejects with an error if other DNS errors occur (e.g., `ETIMEOUT`, `ESERVFAIL` from the *last* attempt, or if `maxAttempts` is reached with such errors).

### Existing Strategies

The application comes with two pre-built strategies:

#### `FailoverStrategy`

**Path:** [`src/rbl/strategies/failover.strategy.ts`](../src/rbl/strategies/failover.strategy.ts)

- **Logic:** Attempts to resolve the hostname using the DNS servers in the order they are provided in the `dnsServers` array.
- It tries one server at a time. If a query to a server fails (e.g., timeout, server error), it moves to the next server in the list.
- **Attempts:** It will try up to `maxAttempts` servers from the `dnsServers` list, or fewer if the list is shorter than `maxAttempts`.
- **Success:** Returns the result from the first server that successfully resolves the hostname.
- **Not Found:** If all attempted servers respond with "not found" type errors (like `NXDOMAIN`, `ENOTFOUND`, `ENODATA`), and the *last* error encountered was one of these, it returns `[]`.
- **Error:** If all attempts fail and the *last* error was a "hard" error (like `ETIMEOUT`, `ESERVFAIL`), it throws the last encountered error.

#### `RoundRobinStrategy`

**Path:** [`src/rbl/strategies/round-robin.strategy.ts`](../src/rbl/strategies/round-robin.strategy.ts)

- **Logic:** Distributes DNS queries across the `dnsServers` in a round-robin fashion.
- It uses the `roundRobinStartIndex` to determine which server to start with for the current RBL check, ensuring that subsequent checks (for different IPs or RBLs handled by the same `RblService` instance) will pick up where the last one left off, effectively distributing load. The `RblService` is responsible for updating its global round-robin index after each call to this strategy.
- **Attempts:** It makes up to `maxAttempts` individual DNS queries. For each attempt, it selects the next server in the round-robin sequence.
- **Success:** Returns the result from the first query attempt that successfully resolves the hostname.
- **Not Found:** If all `maxAttempts` result in "not found" type errors, and the *last* error was one of these, it returns `[]`.
- **Error:** If all `maxAttempts` fail and the *last* error was a "hard" error, it throws the last encountered error.

### Adding a New DNS Resolver Strategy

To add a new DNS resolver strategy:

1. **Create the Strategy Class:**
    - Create a new TypeScript file in the `src/rbl/strategies/` directory (e.g., `my-custom.strategy.ts`).
    - Define a class that implements the `IDnsResolverStrategy` interface.
    - Implement the `resolve` method with your custom logic. You'll likely use Node.js's `dns/promises` module or a similar library for DNS resolution.

    ```typescript
    // src/rbl/strategies/my-custom.strategy.ts
    import { Logger } from '@nestjs/common';
    import { DnsRecordType } from '../enums/dns-record-type.enum';
    import { IDnsResolverStrategy } from './dns-resolver-strategy.interface';
    // Import other necessary modules (e.g., PromisesResolver)

    export class MyCustomStrategy implements IDnsResolverStrategy {
      async resolve(
        hostname: string,
        recordType: DnsRecordType,
        dnsServers: string[],
        clientTimeoutMs: number,
        maxAttempts: number,
        logger: Logger,
        // eslint-disable-next-line @typescript-eslint/no-unused-vars
        _roundRobinStartIndex?: number, // If not used by your strategy
      ): Promise<string[] | string[][]> {
        logger.debug(`MyCustomStrategy resolving ${hostname} type ${recordType}`);
        // Implement your custom DNS resolution logic here
        // - Iterate through servers or attempts based on your strategy
        // - Handle success, "not found" conditions, and errors
        // - Return [] for "not found", throw for other errors after all attempts
        // Example (very basic, needs proper error handling and attempt logic):
        try {
          // const resolver = new PromisesResolver(...);
          // resolver.setServers([dnsServers[0]]);
          // if (recordType === DnsRecordType.A) return await resolver.resolve4(hostname);
          // ...
          throw new Error('Not fully implemented');
        } catch (error) {
          // Handle DnsErrorCode.ENOTFOUND etc. to return []
          // Throw other errors
          throw error;
        }
      }
    }
    ```

2. **Update Configuration (if applicable):**
    - The current application configuration in `src/config/app.config.ts` allows selecting between `failover` and `round-robin` via the `DNS_RESOLUTION_STRATEGY` environment variable.
    - To make your new strategy selectable via configuration:
        - Add your strategy's identifier (e.g., `'my-custom'`) to the `DnsResolutionStrategyType` union in `src/config/app.config.ts`.
        - Update the `RblService` or the place where the strategy is instantiated to recognize and create an instance of your new strategy based on the configuration value. This typically happens in `RblService` where it initializes its `dnsResolverStrategy` property.

3. **Testing:**
    - Thoroughly test your new strategy with various scenarios, including successful resolutions, "not found" cases, server timeouts, and other network errors.

## RBL Profiles (`src/config/rbl-profiles`)

### Concept and Role

RBL Profiles define how the Blacklister application interacts with and interprets responses from specific Real-time Blackhole Lists (RBLs). Each RBL service can have unique characteristics:

- The domain name to query.
- The type of DNS record to look for (e.g., `A`, `TXT`).
- Specific values in DNS responses that indicate an IP is listed (e.g., an `A` record returning `127.0.0.2`).
- How to interpret `TXT` records for additional details.
- How to handle specific error responses from the RBL's DNS servers.

RBL Profiles provide a structured way to configure these RBL-specific behaviors.

### Profile Structure

RBL profiles are typically defined as TypeScript objects. The main configuration file is [`src/config/rbl-profiles.config.ts`](../src/config/rbl-profiles.config.ts), which exports an array of `RblProfile` objects.

**Key fields in an `RblProfile` object (refer to `RblProfile` interface in `rbl.service.ts` or related types for exact structure):**

- `rblDomain`: (String) The domain name of the RBL service (e.g., `zen.spamhaus.org`). This is used to construct the DNS query (e.g., `reversed_ip.rblDomain`).
- `queryRecordType`: ([`DnsRecordType`](../src/rbl/enums/dns-record-type.enum.ts)) The primary DNS record type to query for this RBL (default is usually `A`).
- `listingIndicators`: (Object or Array) Defines what constitutes a positive listing.
  - Example for `A` records: `aRecords: { matches: ['^127\\.0\\.0\\..*'] }` means any `A` record starting with `127.0.0.` indicates a listing.
- `nonListingIndicators`: (Object or Array, less common as "not found" is usually handled by DNS error codes) Defines specific responses that explicitly mean "not listed," if different from standard DNS "not found" errors.
- `fetchTxtRecordOnAListing`: (Boolean) If `true` and an `A` record listing is found, the service will perform a subsequent `TXT` query to the same RBL for more details.
- `txtRecordInterpretation`: (Object) Rules for parsing and interpreting `TXT` records if fetched.
  - Example: `txtRecords: { includes: ['Spam'] }` might mean if the TXT record contains "Spam", it's relevant.
- `errorHandling`: (Object) Defines how to handle specific errors from this RBL's DNS servers.
  - Example: `onServfail: 'retry'` or `onTimeout: 'error_rbl_query'`.

**Example Snippet (Conceptual - refer to actual code for precise structure):**

```typescript
// From src/config/rbl-profiles.config.ts or an override file
export const zenSpamhausProfile: RblProfile = {
  rblDomain: 'zen.spamhaus.org',
  queryRecordType: DnsRecordType.A,
  listingIndicators: {
    aRecords: {
      matches: [
        '^127\\.0\\.0\\.2$', // SBL
        '^127\\.0\\.0\\.3$', // SBL CSS
        '^127\\.0\\.0\\.4$', // XBL (CBL)
        // ... other Spamhaus codes
      ],
    },
  },
  fetchTxtRecordOnAListing: true, // Spamhaus often provides details in TXT
  // ... other properties
};
```

### Adding a New RBL Profile

1. **Gather RBL Information:**
    - Consult the documentation for the RBL service you want to add.
    - Identify its query domain, recommended record type(s), and how it indicates listings (e.g., specific return codes for `A` records, format of `TXT` records).

2. **Create the Profile Configuration:**
    - You can add the new profile object directly to the array in [`src/config/rbl-profiles.config.ts`](../src/config/rbl-profiles.config.ts).
    - Alternatively, for better organization, especially for custom or numerous profiles, you can create a new file in the [`src/config/rbl-profiles/overrides/`](../src/config/rbl-profiles/overrides/) directory (e.g., `my-new-rbl.profile.ts`). This file should export the profile object.

        ```typescript
        // src/config/rbl-profiles/overrides/my-new-rbl.profile.ts
        import { DnsRecordType } from '../../../rbl/enums/dns-record-type.enum';
        import { RblProfile } from '../../../rbl/services/rbl.service'; // Adjust path as needed

        export const myNewRblProfile: RblProfile = {
          rblDomain: 'newrbl.example.com',
          queryRecordType: DnsRecordType.A,
          listingIndicators: {
            aRecords: { matches: ['^10\\.0\\.0\\.1$'] }, // Example
          },
          fetchTxtRecordOnAListing: false,
          // ... other properties as needed
        };
        ```

    - If you create an override file, ensure it's imported and included in the main `rblProfiles` array exported by `src/config/rbl-profiles.config.ts`. The current setup automatically loads profiles from the `overrides` directory.

3. **Testing:**
    - Configure the application to use your new RBL profile (e.g., by adding its domain to `RBL_DOMAINS_TO_USE` if you use that filter, or ensuring it's active by default).
    - Test with known listed and non-listed IPs for that RBL to verify correct interpretation.

### Overrides Directory (`src/config/rbl-profiles/overrides/`)

**Path:** [`src/config/rbl-profiles/overrides/`](../src/config/rbl-profiles/overrides/)

This directory is intended to store individual RBL profile configurations. The main [`rbl-profiles.config.ts`](../src/config/rbl-profiles.config.ts) is set up to automatically load and include profiles defined in `.profile.ts` files within this directory. This makes it easier to manage and add new profiles without modifying the main configuration file extensively.

### Filtering Profiles with `RBL_DOMAINS_TO_USE`

The `RBL_DOMAINS_TO_USE` environment variable acts as a filter.

- If this variable is set (e.g., `RBL_DOMAINS_TO_USE=zen.spamhaus.org,b.barracudacentral.org`), the application will only activate and use the RBL profiles whose `rblDomain` matches one of the domains in the list.
- If `RBL_DOMAINS_TO_USE` is not set or is empty, all RBL profiles defined and loaded (from the main config and overrides) will be active.

This allows users to easily select a subset of the available RBLs for their monitoring needs without altering the codebase.
