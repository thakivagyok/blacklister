import { ApiProperty } from '@nestjs/swagger';

export class CheckIpResponseSummaryDto {
  @ApiProperty({
    example: 10,
    description: 'The total number of RBLs that were checked against.',
  })
  totalRblsChecked: number;

  @ApiProperty({
    example: ['zen.spamhaus.org', 'b.barracudacentral.org'],
    description: 'A list of RBL domains where the IP address was found listed.',
    type: [String],
  })
  rblsListedOn: string[];

  @ApiProperty({
    example: ['dnsbl.sorbs.net'],
    description:
      'A list of RBL domains where an error occurred during the check.',
    type: [String],
  })
  rblsWithError: string[];
}
