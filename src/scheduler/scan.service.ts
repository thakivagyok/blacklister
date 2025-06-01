import { Injectable, Logger } from '@nestjs/common';
import { Cron, CronExpression } from '@nestjs/schedule';
import { ConfigService } from '@nestjs/config';
import { RblService, RblCheckResult } from '../rbl/services/rbl.service'; // Import RblCheckResult
import { PrismaService } from '../prisma/prisma.service';
import { BlacklistStatus } from '@prisma/client'; // Import Prisma model type
import { AppConfig } from '../config/app.config';
import { MonitoredIpsConfig } from '../config/monitored-ips.config';
import { Address4 } from 'ip-address'; // For CIDR parsing
import pLimit from 'p-limit';
import { Prisma } from '@prisma/client'; // Import Prisma namespace for types
import { EventEmitter2 } from '@nestjs/event-emitter';
import { IpNewlyListedEvent } from '../events/ip-newly-listed.event';
import { IpClearedEvent } from '../events/ip-cleared.event';
import { IpListingChangedEvent } from '../events/ip-listing-changed.event';

@Injectable()
export class ScanService {
  private readonly logger = new Logger(ScanService.name);
  private readonly appConfig: AppConfig;
  private readonly monitoredIpsConfig: MonitoredIpsConfig;
  private isScanRunning = false;
  private lastScheduledScanStartTime: Date | null = null;

  constructor(
    private readonly configService: ConfigService,
    private readonly rblService: RblService,
    private readonly prismaService: PrismaService,
    private readonly eventEmitter: EventEmitter2,
  ) {
    const appCfg = this.configService.get<AppConfig>('app');
    if (!appCfg) {
      const errorMessage =
        'Critical: App configuration not loaded in ScanService!';
      this.logger.error(errorMessage);
      throw new Error(errorMessage); // Or InternalServerErrorException
    }
    this.appConfig = appCfg;

    const monitoredIpsCfg =
      this.configService.get<MonitoredIpsConfig>('monitoredIps');
    if (!monitoredIpsCfg) {
      const errorMessage =
        'Critical: Monitored IPs configuration not loaded in ScanService!';
      this.logger.error(errorMessage);
      throw new Error(errorMessage); // Or InternalServerErrorException
    }
    this.monitoredIpsConfig = monitoredIpsCfg;
  }

  // Use cron pattern from appConfig
  @Cron(process.env.SCAN_CRON_PATTERN || CronExpression.EVERY_4_HOURS, {
    name: 'ipBlacklistScan',
  })
  async handleCron() {
    // Ensure config is loaded before trying to use this.appConfig.scanCronPattern directly in decorator
    // For dynamic cron patterns, it's better to fetch from configService inside a method
    // or ensure the service initializes after config is fully ready.
    // The direct use of process.env here is a simplification for the decorator.
    // A more robust way for dynamic cron from config:
    // In constructor: this.schedulerRegistry.addCronJob('ipBlacklistScan', new CronJob(this.appConfig.scanCronPattern, () => this.performScan()));
    // Then `performScan` would be the method body below. For now, keeping it simple.

    if (this.isScanRunning) {
      this.logger.warn('Scan is already in progress. Skipping this run.');
      return;
    }

    this.isScanRunning = true;
    this.lastScheduledScanStartTime = new Date();
    this.logger.log(
      `Starting scheduled IP blacklist scan at ${this.lastScheduledScanStartTime.toISOString()}...`,
    );

    try {
      const ipTargets = this._expandIpTargets();
      if (ipTargets.length === 0) {
        this.logger.log('No IP targets to scan.');
        return;
      }

      this.logger.log(
        `Scanning ${ipTargets.length} individual IP addresses with concurrency limit: ${this.appConfig.maxConcurrentIpChecks}.`,
      );

      const limit = pLimit(this.appConfig.maxConcurrentIpChecks);
      const scanPromises = ipTargets.map((ip) => {
        return limit(async () => {
          this.logger.debug(`Checking IP: ${ip}`);
          try {
            const rblCheckResults: RblCheckResult[] =
              await this.rblService.checkIp(ip);

            const historyEntriesToSave: Prisma.BlacklistHistoryCreateManyInput[] =
              [];
            const newlyListedOnRblsThisScan: RblCheckResult[] = [];
            const newlyClearedFromRblsThisScan: RblCheckResult[] = [];
            const currentlyListedOnRbls: RblCheckResult[] = [];

            // Fetch previous significant states for this IP
            const previousSignificantHistory =
              await this.prismaService.blacklistHistory.findMany({
                where: {
                  ipAddress: ip,
                  status: { in: ['listed', 'not_listed'] },
                },
                orderBy: { checkTimestamp: 'desc' },
                distinct: ['rblDomain'],
              });
            const previousRblStates = new Map<string, string>();
            previousSignificantHistory.forEach((h) =>
              previousRblStates.set(h.rblDomain, h.status),
            );

            const errorStatuses: Array<RblCheckResult['status']> = [
              'error_resolver',
              'error_rbl_query',
              'unknown_rbl_response',
            ];

            for (const result of rblCheckResults) {
              const currentStatus = result.status;
              const rblDomain = result.rblDomain;
              const previousStatus = previousRblStates.get(rblDomain);

              let shouldLogHistory = false;

              if (errorStatuses.includes(currentStatus)) {
                shouldLogHistory = true;
                this.logger.debug(
                  `Logging error status '${currentStatus}' for ${ip} on ${rblDomain} to history.`,
                );
              } else if (currentStatus === 'listed') {
                if (previousStatus !== 'listed') {
                  shouldLogHistory = true;
                  this.logger.debug(
                    `Logging state change to 'listed' for ${ip} on ${rblDomain} (previous: ${previousStatus || 'none'}).`,
                  );
                  newlyListedOnRblsThisScan.push(result); // IP is newly listed on this RBL
                }
              } else if (currentStatus === 'not_listed') {
                if (previousStatus === 'listed') {
                  shouldLogHistory = true;
                  this.logger.debug(
                    `Logging state change to 'not_listed' for ${ip} on ${rblDomain} (previous: 'listed').`,
                  );
                  newlyClearedFromRblsThisScan.push(result); // IP is newly cleared from this RBL
                }
              }

              if (currentStatus === 'listed') {
                // Collect all RBLs that currently list the IP
                currentlyListedOnRbls.push(result);
              }

              if (shouldLogHistory) {
                const historyEntry: Prisma.BlacklistHistoryCreateInput = {
                  ipAddress: ip,
                  rblDomain: result.rblDomain,
                  status: result.status,
                  aRecords: result.aRecords ? result.aRecords : Prisma.JsonNull,
                  txtRecords: result.txtRecords
                    ? result.txtRecords.join('\\n')
                    : null,
                  checkTimestamp: new Date(),
                  errorMessage: result.errorMessage || null,
                };
                historyEntriesToSave.push(historyEntry);
              }
            }

            // Batch create history entries if any are marked for saving
            if (historyEntriesToSave.length > 0) {
              await this.prismaService.blacklistHistory.createMany({
                data: historyEntriesToSave,
              });
            }

            // Upsert BlacklistStatus
            const existingStatus =
              await this.prismaService.blacklistStatus.findUnique({
                where: { ipAddress: ip },
              });

            const currentScanShowsAnyListing = rblCheckResults.some(
              (r) => r.status === 'listed',
            );
            const currentScanHasAnyError = rblCheckResults.some((r) =>
              errorStatuses.includes(r.status),
            );

            let newOverallIsListedInPrisma: boolean;

            if (currentScanShowsAnyListing) {
              newOverallIsListedInPrisma = true;
            } else {
              // No RBLs are 'listed' in the current scan
              if (currentScanHasAnyError && existingStatus?.isListed) {
                // If there was an error in the scan AND the IP was previously marked as listed overall,
                // maintain the listed status due to uncertainty.
                newOverallIsListedInPrisma = true;
                this.logger.warn(
                  `IP ${ip} was previously listed. Current scan for this IP has RBL errors and no active RBL listings. Maintaining overall 'listed' status due to uncertainty.`,
                );
              } else {
                // No active listings, and either no errors or IP wasn't listed before. Safe to mark as not listed.
                newOverallIsListedInPrisma = false;
              }
            }

            const statusData: Partial<BlacklistStatus> = {
              isListed: newOverallIsListedInPrisma,
              lastCheckedAt: new Date(),
            };

            if (newOverallIsListedInPrisma) {
              statusData.lastSeenListedAt = new Date();
              if (!existingStatus?.isListed) {
                // Was not listed before, now it is
                statusData.firstDetectedListingAt = new Date();
              } else if (existingStatus && !statusData.firstDetectedListingAt) {
                // If it was listed before, preserve the original firstDetectedListingAt
                statusData.firstDetectedListingAt =
                  existingStatus.firstDetectedListingAt;
              }
            }
            // Note: If !newOverallIsListedInPrisma, firstDetectedListingAt and lastSeenListedAt
            // are intentionally not cleared here. They retain their historical values.
            // lastSeenListedAt is only updated when a listing is actively seen.

            await this.prismaService.blacklistStatus.upsert({
              where: { ipAddress: ip },
              update: statusData,
              create: {
                ipAddress: ip,
                isListed: statusData.isListed,
                lastCheckedAt: statusData.lastCheckedAt,
                firstDetectedListingAt: statusData.firstDetectedListingAt, // Can be null if never listed
                lastSeenListedAt: statusData.lastSeenListedAt, // Can be null if never listed or not currently listed
              },
            });

            // Emit events based on status change
            if (existingStatus) {
              if (!existingStatus.isListed && newOverallIsListedInPrisma) {
                // Was not listed, now is: Emit IpNewlyListedEvent
                const listedRbls = rblCheckResults.filter(
                  (r) => r.status === 'listed',
                );
                this.eventEmitter.emit(
                  'ip.newly_listed', // Event name (string or symbol)
                  new IpNewlyListedEvent(
                    ip,
                    listedRbls,
                    rblCheckResults,
                    new Date(),
                  ),
                );
                this.logger.log(`IP ${ip} newly listed. Event emitted.`);
              } else if (
                existingStatus.isListed &&
                !newOverallIsListedInPrisma
              ) {
                // Was listed, now is not: Emit IpClearedEvent
                this.eventEmitter.emit(
                  'ip.cleared',
                  new IpClearedEvent(ip, rblCheckResults, new Date()),
                );
                this.logger.log(`IP ${ip} cleared. Event emitted.`);
              } else if (
                existingStatus.isListed && // IP was listed overall before this scan
                newOverallIsListedInPrisma && // IP is still listed overall after this scan (could be due to error rule)
                (newlyListedOnRblsThisScan.length > 0 || // and it was newly listed on at least one RBL
                  newlyClearedFromRblsThisScan.length > 0) // or newly cleared from at least one RBL
              ) {
                this.eventEmitter.emit(
                  'ip.listing_changed',
                  new IpListingChangedEvent(
                    ip,
                    newlyListedOnRblsThisScan,
                    newlyClearedFromRblsThisScan,
                    currentlyListedOnRbls, // All RBLs it's currently listed on
                    rblCheckResults, // All results from this scan for this IP
                    new Date(),
                  ),
                );
                this.logger.log(
                  `IP ${ip} listing changed: Newly listed on ${newlyListedOnRblsThisScan.length} RBL(s), Cleared from ${newlyClearedFromRblsThisScan.length} RBL(s). Remains listed on ${currentlyListedOnRbls.length} RBL(s) (Overall status: ${newOverallIsListedInPrisma ? 'Listed' : 'Not Listed'}). Event emitted.`,
                );
              }
            } else if (newOverallIsListedInPrisma) {
              // Did not exist before (first scan for this IP), and it's listed
              const listedRbls = rblCheckResults.filter(
                (r) => r.status === 'listed',
              );
              this.eventEmitter.emit(
                'ip.newly_listed',
                new IpNewlyListedEvent(
                  ip,
                  listedRbls,
                  rblCheckResults,
                  new Date(),
                ),
              );
              this.logger.log(
                `IP ${ip} detected as listed on first scan. Event emitted.`,
              );
            }

            this.logger.verbose(
              `Processed and saved results for IP ${ip}. Overall listed status for Prisma: ${newOverallIsListedInPrisma}`,
            );
          } catch (ipCheckError: unknown) {
            if (ipCheckError instanceof Error) {
              this.logger.error(
                `Error processing IP ${ip} during scan: ${ipCheckError.message}`,
                ipCheckError.stack,
              );
            } else {
              this.logger.error(
                `Error processing IP ${ip} during scan: ${String(ipCheckError)}`,
              );
            }
            // Decide if this error should halt further processing for this IP or just be logged.
            // For now, it's logged, and Promise.allSettled will capture it.
          }
        });
      });

      // Wait for all concurrent tasks to settle (complete or reject)
      const settledResults = await Promise.allSettled(scanPromises);

      settledResults.forEach((result, index) => {
        if (result.status === 'rejected') {
          this.logger.error(
            `A scan task for IP ${ipTargets[index]} failed: ${result.reason}`,
          );
        }
      });

      this.logger.log('Scheduled IP blacklist scan finished.');
    } catch (error: unknown) {
      if (error instanceof Error) {
        this.logger.error(
          'Error during scheduled IP scan:',
          error.stack,
          error.message,
        );
      } else {
        this.logger.error(`Error during scheduled IP scan: ${String(error)}`);
      }
    } finally {
      this.isScanRunning = false;
    }
  }

  private _expandIpTargets(): string[] {
    if (!this.monitoredIpsConfig?.targets?.length) {
      return [];
    }

    const expandedIps: Set<string> = new Set();
    for (const target of this.monitoredIpsConfig.targets) {
      try {
        if (target.includes('/')) {
          // Handle as CIDR
          const address = new Address4(target); // Represents the CIDR block
          const startIp = address.startAddress(); // This is an Address4 object for the start IP
          const endIp = address.endAddress(); // This is an Address4 object for the end IP

          // The 'as any' is used here because the type definitions for 'ip-address'
          // might not perfectly match the JavaScript reality for bigInt() returning a native BigInt.
          // The library's JavaScript implementation should return a native BigInt.
          const firstIpBigInt = (startIp as any).bigInt();
          const lastIpBigInt = (endIp as any).bigInt();

          if (
            typeof firstIpBigInt !== 'bigint' ||
            typeof lastIpBigInt !== 'bigint'
          ) {
            this.logger.error(
              `Failed to get native BigInt representation for CIDR target "${target}". Start IP: ${startIp.correctForm()}, End IP: ${endIp.correctForm()}. Skipping this CIDR.`,
            );
            continue; // Skip to the next target in the outer loop
          }

          // Iterate using native BigInt arithmetic
          for (
            let currentBigInt = firstIpBigInt;
            currentBigInt <= lastIpBigInt; // Direct comparison for native BigInts
            currentBigInt = currentBigInt + 1n // Increment native BigInt by 1n
          ) {
            // Address4.fromBigInt is expected to take a native BigInt and return an Address4 instance.
            // Again, 'as any' can be a safeguard if type definitions are imperfect.
            expandedIps.add(
              (Address4 as any).fromBigInt(currentBigInt).correctForm(),
            );
          }
        } else if (Address4.isValid(target)) {
          // Handle as a single valid IPv4 address
          expandedIps.add(new Address4(target).correctForm());
        } else {
          // If it's not a CIDR (does not include '/') and not a valid single IPv4 address
          this.logger.warn(
            `Target "${target}" is not a valid IPv4 address or CIDR notation.`,
          );
        }
      } catch (error: unknown) {
        let message = `Error processing IP target "${target}"`;
        if (error instanceof Error) message = `${message}: ${error.message}`;
        else if (typeof error === 'string') message = `${message}: ${error}`;
        this.logger.error(message);
      }
    }
    return Array.from(expandedIps);
  }

  public getLastScheduledScanStartTime(): Date | null {
    return this.lastScheduledScanStartTime;
  }
}
