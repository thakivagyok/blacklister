import { DnsRecordType } from '../enums/dns-record-type.enum';
import { Logger } from '@nestjs/common';

export interface IDnsResolverStrategy {
  resolve(
    hostname: string,
    recordType: DnsRecordType,
    dnsServers: string[],
    clientTimeoutMs: number,
    maxAttempts: number, // Renamed from maxAttemptsPerRblCheck for generic strategy use
    logger: Logger,
    // For RoundRobinStrategy: the current global index to start from.
    // RblService will manage the update of its global index after the call.
    roundRobinStartIndex?: number,
  ): Promise<string[] | string[][]>; // Returns empty array for "not found" based on last error, throws for other errors.
}
