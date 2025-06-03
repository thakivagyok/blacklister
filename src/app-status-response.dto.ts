import { ApiProperty } from '@nestjs/swagger';

export class AppStatusResponseDto {
  @ApiProperty({
    example: 'ok',
    description: 'The current operational status of the application.',
  })
  status: string;

  @ApiProperty({
    example: '12h 30m 15s',
    description: 'The uptime of the application.',
  })
  uptime: string;

  @ApiProperty({
    example: '2024-07-30T10:00:00.000Z',
    description:
      'The timestamp of the last scheduled scan (ISO 8601), or null if no scan has run yet.',
    nullable: true,
  })
  lastScheduledScan: string | null;
}
