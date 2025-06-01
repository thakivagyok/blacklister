import { RblCheckResult } from '../rbl/services/rbl.service';

export class IpListingChangedEvent {
  constructor(
    public readonly ipAddress: string,
    public readonly newlyListedOnRbls: RblCheckResult[],
    public readonly newlyClearedFromRbls: RblCheckResult[],
    public readonly currentlyListedOnRbls: RblCheckResult[],
    public readonly allRblCheckResults: RblCheckResult[],
    public readonly eventTimestamp: Date,
  ) {}
}
