import { registerAs } from '@nestjs/config';

export interface AppConfig {
  port: number;
  apiKey: string;
  dnsServers: string[];
  dnsResolverStrategy: 'failover' | 'round-robin';
  dnsClientTimeoutMs: number;
  dnsMaxAttemptsPerRblCheck: number;
  scanCronPattern: string;
  maxConcurrentIpChecks: number;
  delayBetweenRblQueriesMs: number;
  throttlerWhitelistedIps?: string[]; // Optional array of whitelisted IPs
}

export default registerAs('app', (): AppConfig => {
  return {
    port: process.env.PORT ? parseInt(process.env.PORT, 10) : 3000,
    apiKey: process.env.API_KEY as string, // API_KEY must be set in environment
    dnsServers: process.env.DNS_SERVERS
      ? process.env.DNS_SERVERS.split(',')
      : ['1.1.1.1', '8.8.8.8'], // Example DNS servers
    dnsResolverStrategy:
      (process.env.DNS_RESOLVER_STRATEGY as 'failover' | 'round-robin') ||
      'failover',
    dnsClientTimeoutMs: process.env.DNS_CLIENT_TIMEOUT_MS
      ? parseInt(process.env.DNS_CLIENT_TIMEOUT_MS, 10)
      : 2000,
    dnsMaxAttemptsPerRblCheck: process.env.DNS_MAX_ATTEMPTS_PER_RBL_CHECK
      ? parseInt(process.env.DNS_MAX_ATTEMPTS_PER_RBL_CHECK, 10)
      : 3,
    scanCronPattern: process.env.SCAN_CRON_PATTERN || '0 */4 * * *', // Every 4 hours
    maxConcurrentIpChecks: process.env.MAX_CONCURRENT_IP_CHECKS
      ? parseInt(process.env.MAX_CONCURRENT_IP_CHECKS, 10)
      : 10,
    delayBetweenRblQueriesMs: process.env.DELAY_BETWEEN_RBL_QUERIES_MS
      ? parseInt(process.env.DELAY_BETWEEN_RBL_QUERIES_MS, 10)
      : 50,
    throttlerWhitelistedIps: process.env.THROTTLER_WHITELISTED_IPS
      ? process.env.THROTTLER_WHITELISTED_IPS.split(',')
          .map((ip) => ip.trim())
          .filter((ip) => ip.length > 0)
      : [], // Default to an empty array
  };
});
