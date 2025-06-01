import { Logger } from '@nestjs/common';
import { Resolver as PromisesResolver } from 'dns/promises';
import { DnsRecordType } from '../enums/dns-record-type.enum';
import { DnsErrorCode } from '../enums/dns-error-code.enum';
import { IDnsResolverStrategy } from './dns-resolver-strategy.interface';

export class RoundRobinStrategy implements IDnsResolverStrategy {
  async resolve(
    hostname: string,
    recordType: DnsRecordType,
    dnsServers: string[],
    clientTimeoutMs: number,
    maxAttempts: number,
    logger: Logger,
    roundRobinStartIndex = 0, // Default to 0 if not provided
  ): Promise<string[] | string[][]> {
    let lastError: Error | undefined;

    if (!dnsServers || dnsServers.length === 0) {
      logger.error('RoundRobinStrategy: No DNS servers provided.');
      throw new Error('No DNS servers configured for round-robin strategy.');
    }

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const serverIndex = (roundRobinStartIndex + attempt) % dnsServers.length;
      const server = dnsServers[serverIndex];

      logger.debug(
        `Attempt ${attempt + 1}/${maxAttempts} (RoundRobin) for ${hostname} type ${recordType} via ${server} (index ${serverIndex})`,
      );

      try {
        const resolver = new PromisesResolver({
          timeout: clientTimeoutMs,
          tries: 1, // Each attempt with this strategy uses one try
        });
        resolver.setServers([server]);

        if (recordType === DnsRecordType.A) {
          return await resolver.resolve4(hostname);
        } else if (recordType === DnsRecordType.TXT) {
          return await resolver.resolveTxt(hostname);
        }
      } catch (error: unknown) {
        const currentError =
          error instanceof Error ? error : new Error(String(error));
        lastError = currentError;
        const errorCode = (currentError as Error & { code?: string })?.code;

        if (
          errorCode === DnsErrorCode.ENOTFOUND ||
          errorCode === DnsErrorCode.NXDOMAIN ||
          errorCode === DnsErrorCode.ENODATA
        ) {
          logger.debug(
            `DNS query to ${server} (RoundRobin) for ${hostname} (attempt ${attempt + 1}) resulted in ${errorCode}. Message: ${currentError.message}`,
          );
        } else {
          logger.warn(
            `DNS query to ${server} (RoundRobin) for ${hostname} (attempt ${attempt + 1}) failed: ${currentError.message} (Code: ${errorCode || 'N/A'})`,
          );
        }
        // Continue to next server on failure
      }
    }

    // If loop completes, all attempts failed. lastError will be set.
    if (lastError) {
      const lastErrorCode = (lastError as Error & { code?: string })?.code;
      if (
        lastErrorCode === DnsErrorCode.ENOTFOUND ||
        lastErrorCode === DnsErrorCode.NXDOMAIN ||
        lastErrorCode === DnsErrorCode.ENODATA
      ) {
        logger.debug(
          `All DNS round-robin attempts for ${hostname} type ${recordType} failed, with the last attempt resulting in ${lastErrorCode}. Considering as 'not_listed'. Message: ${lastError.message}`,
        );
        return []; // Signal "not found"
      } else {
        logger.error(
          `All DNS round-robin attempts for ${hostname} type ${recordType} failed. Last attempt error: ${lastError.message} (Code: ${lastErrorCode || 'N/A'}). Throwing.`,
        );
        throw lastError;
      }
    }

    // Should not be reached if maxAttempts > 0, as lastError would be set.
    logger.error(
      `RoundRobinStrategy for ${hostname} type ${recordType} unexpectedly completed without success or a final error.`,
    );
    throw new Error(
      `DNS resolution failed for ${hostname} after all round-robin attempts, but no specific error was captured.`,
    );
  }
}
