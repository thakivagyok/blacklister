import { ApiProperty } from '@nestjs/swagger';

export class RblCheckResultDto {
  @ApiProperty({
    example: 'zen.spamhaus.org',
    description: 'The domain name of the RBL that was checked.',
  })
  rblDomain: string;

  @ApiProperty({
    example: 'listed',
    enum: [
      'listed',
      'not_listed',
      'error_resolver',
      'error_rbl_query',
      'unknown_rbl_response',
    ],
    description: 'The status of the IP address on this RBL.',
  })
  status:
    | 'listed'
    | 'not_listed'
    | 'error_resolver'
    | 'error_rbl_query'
    | 'unknown_rbl_response';

  @ApiProperty({
    example: ['127.0.0.2', '127.0.0.4'],
    description:
      'A records returned by the RBL, typically indicating a listing.',
    required: false,
  })
  aRecords?: string[];

  @ApiProperty({
    example: ['Spam source see https://www.spamhaus.org/sbl/query/SBLXYZ'],
    description:
      'TXT records returned by the RBL, often providing more details about the listing.',
    required: false,
  })
  txtRecords?: string[];

  @ApiProperty({
    example: 123,
    description: 'The duration of the RBL check in milliseconds.',
    required: false,
  })
  checkDurationMs?: number;

  @ApiProperty({
    example: 'DNS query timed out',
    description: 'Error message if the check encountered an issue.',
    required: false,
  })
  errorMessage?: string;
}
