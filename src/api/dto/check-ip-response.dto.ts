import { ApiProperty } from '@nestjs/swagger';
import { RblCheckResultDto } from './rbl-check-result.dto';
import { CheckIpResponseSummaryDto } from './check-ip-response-summary.dto';

export class CheckIpResponseDto {
  @ApiProperty({
    example: '1.2.3.4',
    description: 'The IP address that was queried.',
  })
  queriedIp: string;

  @ApiProperty({
    example: '2024-07-29T10:30:00.000Z',
    description: 'The timestamp of when the check was performed (ISO 8601).',
  })
  checkTimestamp: string; // Kept as string for ISO format

  @ApiProperty({
    example: 'listed',
    enum: ['listed', 'not_listed', 'partial_error'],
    description:
      'The overall status of the IP address based on all RBL checks.',
  })
  overallStatus: 'listed' | 'not_listed' | 'partial_error';

  @ApiProperty({
    type: () => [RblCheckResultDto],
    description: 'An array of results from each RBL check performed.',
  })
  rblResults: RblCheckResultDto[];

  @ApiProperty({
    type: () => CheckIpResponseSummaryDto,
    description: 'A summary of the RBL check results.',
  })
  summary: CheckIpResponseSummaryDto;
}
