import {
  Injectable,
  Logger,
  InternalServerErrorException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AppConfig } from '../../config/app.config';
import {
  RblProfilesConfig,
  RblProfile,
} from '../../config/rbl-profiles.config';
// Resolver import will be in strategies
import { DnsRecordType } from '../enums/dns-record-type.enum';
import { IDnsResolverStrategy } from '../strategies/dns-resolver-strategy.interface';
import { FailoverStrategy } from '../strategies/failover.strategy';
import { RoundRobinStrategy } from '../strategies/round-robin.strategy';

export interface RblCheckResult {
  rblDomain: string;
  status:
    | 'listed'
    | 'not_listed'
    | 'error_resolver'
    | 'error_rbl_query'
    | 'unknown_rbl_response';
  aRecords?: string[];
  txtRecords?: string[]; // Array of TXT record strings
  checkDurationMs?: number;
  errorMessage?: string;
}

@Injectable()
export class RblService {
  private readonly logger = new Logger(RblService.name);
  private readonly appConfig: AppConfig;
  private readonly rblProfiles: RblProfilesConfig;
  private roundRobinDnsIndex = 0; // For round-robin strategy
  private readonly dnsStrategy: IDnsResolverStrategy;

  constructor(private readonly configService: ConfigService) {
    const appCfg = this.configService.get<AppConfig>('app');
    if (!appCfg) {
      this.logger.error('Critical: App configuration not loaded!');
      throw new InternalServerErrorException('App configuration is missing.');
    }
    this.appConfig = appCfg;

    const rblCfg = this.configService.get<RblProfilesConfig>('rblProfiles');
    if (!rblCfg) {
      this.logger.error('Critical: RBL profiles configuration not loaded!');
      // Depending on strictness, you might allow empty profiles if the array itself is there
      throw new InternalServerErrorException(
        'RBL profiles configuration is missing.',
      );
    }
    this.rblProfiles = rblCfg;

    if (this.rblProfiles.length === 0) {
      this.logger.warn('No RBL profiles loaded from configuration!');
    }

    // Initialize DNS strategy
    if (this.appConfig.dnsResolverStrategy === 'failover') {
      this.dnsStrategy = new FailoverStrategy();
    } else if (this.appConfig.dnsResolverStrategy === 'round-robin') {
      this.dnsStrategy = new RoundRobinStrategy();
    } else {
      const errMsg = `Unsupported DNS resolver strategy: ${this.appConfig.dnsResolverStrategy as string}`;
      this.logger.error(errMsg);
      throw new InternalServerErrorException(errMsg);
    }
  }

  async checkIp(ipAddress: string): Promise<RblCheckResult[]> {
    const results: RblCheckResult[] = [];
    this.logger.log(
      `Starting RBL check for IP: ${ipAddress} against ${this.rblProfiles.length} RBLs.`,
    );

    if (this.rblProfiles.length === 0) {
      this.logger.warn('No RBL profiles configured. Skipping check.');
      return [];
    }

    for (const profile of this.rblProfiles) {
      const startTime = Date.now();
      // const errorResult: Partial<RblCheckResult> = {}; // This variable was unused

      try {
        const queryHostname = this.constructQueryHostname(
          ipAddress,
          profile.rblDomain,
        );
        this.logger.debug(
          `Querying ${profile.rblDomain} for ${ipAddress} via ${queryHostname}`,
        );

        const { aRecords, txtRecordsData, status, errorMessage } =
          await this.performDnsLookup(queryHostname, profile);

        // errorResult.errorMessage = errorMessage; // This assignment was to an unused variable

        results.push({
          rblDomain: profile.rblDomain,
          status: status,
          aRecords: aRecords,
          txtRecords: txtRecordsData,
          checkDurationMs: Date.now() - startTime,
          errorMessage: errorMessage, // Use errorMessage directly from performDnsLookup
        });
      } catch (error: unknown) {
        // Typed as unknown
        const checkDurationMs = Date.now() - startTime;
        let message = 'An unknown error occurred';
        let stack: string | undefined;

        if (error instanceof Error) {
          message = error.message;
          stack = error.stack;
        } else if (typeof error === 'string') {
          message = error;
        }

        this.logger.error(
          `Error checking IP ${ipAddress} against ${profile.rblDomain}: ${message}`,
          stack,
        );
        results.push({
          rblDomain: profile.rblDomain,
          status: 'error_rbl_query',
          checkDurationMs,
          errorMessage: message, // Use message from this catch block
        });
      }
    }
    return results;
  }

  private constructQueryHostname(ip: string, rblDomain: string): string {
    const reversedIp = ip.split('.').reverse().join('.');
    return `${reversedIp}.${rblDomain}`;
  }

  private async performDnsLookup(
    hostname: string,
    profile: RblProfile,
  ): Promise<{
    aRecords?: string[];
    txtRecordsData?: string[];
    status: RblCheckResult['status'];
    errorMessage?: string;
  }> {
    this.logger.debug(
      `Performing DNS lookup for ${hostname} with profile ${profile.rblDomain}`,
    );

    try {
      let rawDnsResultFromStrategy: string[] | string[][] | undefined;
      let lookupError: Error | undefined;
      let wasExplicitlyNotFound = false;

      try {
        // Ensure queryRecordType from profile is compatible with DnsRecordType enum
        // This might require adjusting RblProfile definition or casting here if they are already aligned strings
        let recordTypeToQuery: DnsRecordType;
        if (profile.queryRecordType === 'A') {
          recordTypeToQuery = DnsRecordType.A;
        } else if (profile.queryRecordType === 'TXT') {
          recordTypeToQuery = DnsRecordType.TXT;
        } else {
          const unknownQueryType = profile.queryRecordType as string;
          this.logger.warn(
            `Unsupported queryRecordType: ${unknownQueryType} for ${profile.rblDomain}`,
          );
          return {
            status: 'error_rbl_query',
            errorMessage: `Unsupported query type ${unknownQueryType}`,
          };
        }

        rawDnsResultFromStrategy = await this._resolveDnsWithStrategy(
          hostname,
          recordTypeToQuery,
        );

        // Check if _resolveDnsWithStrategy returned an empty array, indicating "not found"
        if (rawDnsResultFromStrategy.length === 0) {
          wasExplicitlyNotFound = true;
        }
      } catch (e: unknown) {
        // This catch block now only handles true resolver errors thrown by _resolveDnsWithStrategy
        if (e instanceof Error) {
          lookupError = e;
        } else {
          lookupError = new Error(String(e));
        }
      }

      if (wasExplicitlyNotFound) {
        this.logger.debug(
          `DNS resolution for ${hostname} type ${profile.queryRecordType} resulted in ENOTFOUND/NXDOMAIN/ENODATA from all servers.`,
        );
        return {
          status: 'not_listed',
          // errorMessage is intentionally omitted here for 'not_listed' status
          // when wasExplicitlyNotFound is true, as per requirements.
        };
      }

      if (lookupError) {
        this.logger.warn(
          `DNS resolution failed for ${hostname} type ${profile.queryRecordType} due to resolver error: ${lookupError.message}`,
        );
        return { status: 'error_resolver', errorMessage: lookupError.message };
      }

      // Process successful DNS results if rawDnsResultFromStrategy is defined and non-empty
      if (rawDnsResultFromStrategy && rawDnsResultFromStrategy.length > 0) {
        if (
          profile.queryRecordType === 'A' &&
          Array.isArray(rawDnsResultFromStrategy) // Should always be true here for 'A'
        ) {
          const addresses = rawDnsResultFromStrategy as string[];
          const isListed = addresses.some((addr) =>
            profile.listingIndicators.some(
              (indicator) =>
                indicator.recordType === 'A' &&
                new RegExp(indicator.valuePattern).test(addr),
            ),
          );
          if (isListed) {
            let txtRecordsData: string[] | undefined;
            if (profile.fetchTxtRecordOnAListing) {
              try {
                const secondaryTxtResult = await this._resolveDnsWithStrategy(
                  hostname,
                  DnsRecordType.TXT,
                );
                // secondaryTxtResult is string[][]
                if (secondaryTxtResult.length > 0) {
                  txtRecordsData = (secondaryTxtResult as string[][]).flat();
                } else {
                  this.logger.debug(
                    `Secondary TXT lookup for ${hostname} (post A-listing) resulted in ENOTFOUND/NXDOMAIN/ENODATA.`,
                  );
                  // txtRecordsData remains undefined or could be set to []
                }
              } catch (txtErrUnknown: unknown) {
                let txtMessage =
                  'Secondary TXT lookup failed due to resolver error';
                if (txtErrUnknown instanceof Error) {
                  txtMessage = txtErrUnknown.message;
                } else if (typeof txtErrUnknown === 'string') {
                  txtMessage = txtErrUnknown;
                }
                this.logger.warn(
                  `Secondary TXT lookup for ${hostname} (post A-listing) failed: ${txtMessage}`,
                );
              }
            }
            return { aRecords: addresses, txtRecordsData, status: 'listed' };
          }
        } else if (
          profile.queryRecordType === 'TXT' &&
          Array.isArray(rawDnsResultFromStrategy) // Should always be true here for 'TXT'
        ) {
          const txtRecordArrays = rawDnsResultFromStrategy as string[][];
          const txtRecordsFlat = txtRecordArrays.flat();
          const isListedByTxt = txtRecordsFlat.some((txt) =>
            profile.listingIndicators.some(
              (indicator) =>
                indicator.recordType === 'TXT' &&
                new RegExp(indicator.valuePattern).test(txt),
            ),
          );
          if (isListedByTxt) {
            return { txtRecordsData: txtRecordsFlat, status: 'listed' };
          }
        }
      }
      // If no listing conditions were met by the primary query type, or if rawDnsResultFromStrategy was empty but not caught by wasExplicitlyNotFound (should not happen)
      return { status: 'not_listed' };
    } catch (error: unknown) {
      // This catch block is for unexpected errors within performDnsLookup itself (e.g., programming errors)
      let message = 'Unexpected error in performDnsLookup logic';
      if (error instanceof Error) message = error.message;
      else if (typeof error === 'string') message = error;
      this.logger.error(
        `Internal error during DNS processing for ${hostname}: ${message}`,
        (error as Error)?.stack,
      );
      return { status: 'error_rbl_query', errorMessage: message };
    }
  }

  private async _resolveDnsWithStrategy(
    hostname: string,
    recordType: DnsRecordType,
  ): Promise<string[] | string[][]> {
    const {
      dnsServers,
      dnsClientTimeoutMs,
      dnsMaxAttemptsPerRblCheck,
      dnsResolverStrategy,
    } = this.appConfig;

    // Determine the starting index for round-robin if applicable
    const currentRoundRobinIndex =
      dnsResolverStrategy === 'round-robin'
        ? this.roundRobinDnsIndex
        : undefined;

    try {
      const result = await this.dnsStrategy.resolve(
        hostname,
        recordType,
        dnsServers,
        dnsClientTimeoutMs,
        dnsMaxAttemptsPerRblCheck, // Passed as maxAttempts to the strategy
        this.logger,
        currentRoundRobinIndex,
      );

      // If round-robin was used, RblService updates its global index.
      // The strategy is expected to have made up to dnsMaxAttemptsPerRblCheck attempts.
      if (
        dnsResolverStrategy === 'round-robin' &&
        dnsServers &&
        dnsServers.length > 0
      ) {
        this.roundRobinDnsIndex =
          (this.roundRobinDnsIndex + dnsMaxAttemptsPerRblCheck) %
          dnsServers.length;
      }
      return result;
    } catch (error) {
      // Errors thrown by the strategy (e.g., hard DNS errors) are re-thrown
      // to be caught by performDnsLookup.
      this.logger.error(
        `DNS strategy failed for ${hostname} type ${recordType}. Error: ${(error as Error).message}`,
      );
      throw error;
    }
  }
}
