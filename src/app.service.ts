import { Injectable } from '@nestjs/common';
import { ScanService } from './scheduler/scan.service';

@Injectable()
export class AppService {
  constructor(private readonly scanService: ScanService) {} // Added constructor

  getStatus(): {
    status: string;
    uptime: string;
    lastScheduledScan: string | null;
  } {
    const uptimeInSeconds = Math.floor(process.uptime());
    const days = Math.floor(uptimeInSeconds / (3600 * 24));
    const hours = Math.floor((uptimeInSeconds % (3600 * 24)) / 3600);
    const minutes = Math.floor((uptimeInSeconds % 3600) / 60);
    const seconds = Math.floor(uptimeInSeconds % 60);

    let uptimeString = '';
    if (days > 0) uptimeString += `${days} day(s), `;
    if (hours > 0 || days > 0) uptimeString += `${hours} hour(s), `;
    if (minutes > 0 || hours > 0 || days > 0)
      uptimeString += `${minutes} minute(s), `;
    uptimeString += `${seconds} second(s)`;

    const lastScanTime = this.scanService.getLastScheduledScanStartTime();

    return {
      status: 'OK',
      uptime: uptimeString,
      lastScheduledScan: lastScanTime ? lastScanTime.toISOString() : null,
    };
  }
}
