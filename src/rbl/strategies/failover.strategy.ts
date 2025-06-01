import { Logger } from '@nestjs/common';
import { Resolver as PromisesResolver } from 'dns/promises';
import { DnsRecordType } from '../enums/dns-record-type.enum';
import { DnsErrorCode } from '../enums/dns-error-code.enum';
import { IDnsResolverStrategy } from './dns-resolver-strategy.interface';

export class FailoverStrategy implements IDnsResolverStrategy {
  async resolve(
    hostname: string,
    recordType: DnsRecordType,
    dnsServers: string[],
    clientTimeoutMs: number,
    maxAttempts: number,
    logger: Logger,
    // roundRobinStartIndex is not used by FailoverStrategy, but is part of the interface
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    _roundRobinStartIndex?: number,
  ): Promise<string[] | string[][]> {
    let lastError: Error | undefined;

    const actualFailoverAttempts = Math.min(dnsServers.length, maxAttempts);

    for (let attempt = 0; attempt < actualFailoverAttempts; attempt++) {
      const server = dnsServers[attempt];
      logger.debug(
        `Attempt ${attempt + 1}/${actualFailoverAttempts} (Failover) for ${hostname} type ${recordType} via ${server}`,
      );
      try {
        const resolver = new PromisesResolver({
          timeout: clientTimeoutMs,
          tries: 1, // Each attempt with this strategy uses one try with the specific resolver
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
            `DNS query to ${server} for ${hostname} (attempt ${attempt + 1}) resulted in ${errorCode}. Message: ${currentError.message}`,
          );
        } else {
          logger.warn(
            `DNS query to ${server} for ${hostname} (attempt ${attempt + 1}) failed: ${currentError.message} (Code: ${errorCode || 'N/A'})`,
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
          `All DNS failover attempts for ${hostname} type ${recordType} failed, with the last attempt resulting in ${lastErrorCode}. Considering as 'not_listed'. Message: ${lastError.message}`,
        );
        return []; // Signal "not found"
      } else {
        logger.error(
          `All DNS failover attempts for ${hostname} type ${recordType} failed. Last attempt error: ${lastError.message} (Code: ${lastErrorCode || 'N/A'}). Throwing.`,
        );
        throw lastError;
      }
    }
    // Should not be reached if dnsServers is not empty and maxAttempts > 0,
    // as lastError would be set. Added for type completeness.
    logger.error(
      `FailoverStrategy for ${hostname} type ${recordType} unexpectedly completed without success or a final error.`,
    );
    throw new Error(
      `DNS resolution failed for ${hostname} after all failover attempts, but no specific error was captured.`,
    );
  }
}
