import { registerAs } from '@nestjs/config';
import { Logger } from '@nestjs/common';

export interface RblErrorHandling {
  onServfail: 'retry' | 'mark_unknown' | 'treat_as_not_listed';
  onTimeout: 'retry' | 'mark_unknown' | 'treat_as_not_listed';
  maxRetries: number;
}

export interface RblTxtRecordInterpretation {
  providesReason?: boolean;
  reasonPattern?: string; // Regex to extract reason
}

export interface RblListingIndicator {
  recordType: 'A' | 'TXT';
  valuePattern: string; // Regex
  signifies: 'listed' | 'detailed_info_follows';
}

export interface RblNonListingIndicator {
  dnsResponseCode: string; // NXDOMAIN or other codes
  signifies: 'not_listed';
}

export interface RblProfile {
  rblDomain: string;
  queryRecordType: 'A' | 'TXT';
  listingIndicators: RblListingIndicator[];
  nonListingIndicators: RblNonListingIndicator[];
  fetchTxtRecordOnAListing: boolean;
  txtRecordInterpretation?: RblTxtRecordInterpretation;
  errorHandling: RblErrorHandling;
}

export type RblProfilesConfig = RblProfile[];

export const defaultErrorHandling: RblErrorHandling = {
  onServfail: 'retry',
  onTimeout: 'retry',
  maxRetries: 2,
};

export const defaultListingIndicators: RblListingIndicator[] = [
  { recordType: 'A', valuePattern: '^127\\.0\\.0\\..*', signifies: 'listed' },
];

export const defaultNonListingIndicators: RblNonListingIndicator[] = [
  { dnsResponseCode: 'NXDOMAIN', signifies: 'not_listed' },
];

const createDefaultRblProfile = (
  domain: string,
  fetchTxt = true,
): RblProfile => ({
  rblDomain: domain,
  queryRecordType: 'A',
  listingIndicators: defaultListingIndicators,
  nonListingIndicators: defaultNonListingIndicators,
  fetchTxtRecordOnAListing: fetchTxt,
  txtRecordInterpretation: fetchTxt ? { providesReason: true } : undefined,
  errorHandling: defaultErrorHandling,
});

// Master list of all RBL domains to be configured.
const allManagedRblDomains: string[] = [
  'access.redhawk.org',
  'b.barracudacentral.org',
  'bl.blocklist.de',
  'bl.nordspam.com',
  'bl.scientificspam.net',
  'bl.spamcop.net',
  'blacklist.sci.kun.nl',
  'bogons.cymru.com', // Specific configuration defined below
  'cbl.abuseat.org',
  'db.wpbl.info',
  'dnsbl-1.uceprotect.net',
  'dnsbl-2.uceprotect.net',
  'dnsbl-3.uceprotect.net',
  'dnsbl.dronebl.org',
  'dnsbl.tornevall.org',
  'dyna.spamrats.com',
  'ips.backscatterer.org',
  'korea.services.net',
  'pbl.spamhaus.org',
  'psbl.surriel.com',
  'sbl.spamhaus.org',
  'spam.spamrats.com',
  'xbl.spamhaus.org',
  'zen.spamhaus.org', // Specific configuration defined below
];

// Logger for this configuration file
const logger = new Logger('RblProfilesConfig');

// Dynamically load RBL profiles
const rblProfiles: RblProfilesConfig = [];

// Type for the dynamically imported override module
type RblOverrideModule = {
  default: Omit<RblProfile, 'rblDomain'>;
};

// Asynchronously load all profiles
async function loadProfiles() {
  for (const domain of allManagedRblDomains) {
    try {
      // Adjust the path according to your project structure and output directory
      // Assuming '.ts' files are compiled to '.js' in a similar structure or handled by a loader
      const overrideModule = (await import(
        `./rbl-profiles/overrides/${domain}.profile`
      )) as RblOverrideModule; // Type assertion

      if (overrideModule.default) {
        rblProfiles.push({
          rblDomain: domain,
          ...overrideModule.default,
        });
        logger.debug(`Successfully loaded override profile for ${domain}`);
      } else {
        // This case should ideally not be hit if the .profile.ts files are structured correctly
        logger.warn(
          `Override file for ${domain} loaded but has no default export. Falling back to default.`,
        );
        rblProfiles.push(createDefaultRblProfile(domain));
      }
    } catch (error) {
      // Check if the error is due to module not found
      // Error codes/types can vary based on the JS environment (Node.js, Bun, Deno)
      // For Node.js, 'MODULE_NOT_FOUND' is common.
      if (
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        (error as { code: string }).code === 'MODULE_NOT_FOUND'
      ) {
        // Removed log: No override profile found for ${domain}. Using default profile.
        // Default profile is used silently in this case.
      } else if (error instanceof Error) {
        // Log other errors more verbosely as they might indicate a problem
        logger.error(
          `Error loading override profile for ${domain}: ${error.message}. Using default profile.`,
          error.stack,
        );
      } else {
        // Fallback for unknown error types
        logger.error(
          `An unknown error occurred while loading override profile for ${domain}. Using default profile.`,
        );
      }
      rblProfiles.push(createDefaultRblProfile(domain));
    }
  }
}

// It's important to handle the asynchronous nature of profile loading.
// The `registerAs` function expects a synchronous return or a Promise.
// We'll wrap the loading in a way that it completes before the config is used.
// For simplicity in this example, we'll assume `loadProfiles` is called appropriately
// or the `registerAs` function is adapted to handle this.
// A common pattern is to return a Promise from `registerAs` if async ops are needed.

// Placeholder for ensuring profiles are loaded before export.
// In a real NestJS app, this might be handled in an AppModule's onModuleInit,
// or by making the registerAs function itself async and awaiting loadProfiles.
// For now, this setup assumes `rblProfiles` will be populated.
// A more robust solution would involve `registerAs` returning a Promise.

export default registerAs(
  'rblProfiles',
  async (): Promise<RblProfilesConfig> => {
    // Ensure profiles are loaded before proceeding
    if (rblProfiles.length === 0) {
      // Simple check to prevent re-loading if already populated
      await loadProfiles();
    }

    const envRblDomainsToUse = process.env.RBL_DOMAINS_TO_USE;

    if (envRblDomainsToUse && envRblDomainsToUse.trim() !== '') {
      const domainsToUse = envRblDomainsToUse
        .split(',')
        .map((domain) => domain.trim())
        .filter((domain) => domain.length > 0);

      if (domainsToUse.length > 0) {
        const activeRblProfiles: RblProfile[] = [];
        logger.log(
          `Processing RBL domains based on RBL_DOMAINS_TO_USE: ${domainsToUse.join(
            ', ',
          )}`,
        );

        for (const domainName of domainsToUse) {
          const managedProfile = rblProfiles.find(
            (profile) => profile.rblDomain === domainName,
          );
          if (managedProfile) {
            activeRblProfiles.push(managedProfile);
          } else {
            activeRblProfiles.push(createDefaultRblProfile(domainName));
          }
        }
        return activeRblProfiles;
      } else {
        // This case handles if RBL_DOMAINS_TO_USE was set but parsed to an empty list (e.g., " , ,, ")
        logger.warn(
          'RBL_DOMAINS_TO_USE environment variable was set but contained no valid domains. Falling back to all managed RBL profiles.',
        );
        return rblProfiles; // Fallback to all managed profiles
      }
    } else {
      logger.log(
        'RBL_DOMAINS_TO_USE not set or empty. Falling back to all managed RBL profiles.',
      );
      return rblProfiles; // Default to all managed profiles
    }
  },
);
