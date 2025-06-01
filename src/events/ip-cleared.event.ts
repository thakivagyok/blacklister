import { RblCheckResult } from '../rbl/services/rbl.service';

export class IpClearedEvent {
  constructor(
    public readonly ipAddress: string,
    // Optional: you might want to include which RBLs it was cleared from if that's relevant,
    // or the full check results for context.
    public readonly allRblCheckResults: RblCheckResult[],
    public readonly eventTimestamp: Date,
  ) {}
}
