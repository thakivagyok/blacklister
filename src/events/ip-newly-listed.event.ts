import { RblCheckResult } from '../rbl/services/rbl.service';

export class IpNewlyListedEvent {
  constructor(
    public readonly ipAddress: string,
    public readonly listedRbls: RblCheckResult[], // Only RBLs where status is 'listed'
    public readonly allRblCheckResults: RblCheckResult[], // All results for context
    public readonly eventTimestamp: Date,
  ) {}
}
