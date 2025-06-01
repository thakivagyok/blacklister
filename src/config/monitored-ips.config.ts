import { registerAs } from '@nestjs/config';

export type MonitoredIpTarget = string;

export interface MonitoredIpsConfig {
  targets: MonitoredIpTarget[];
}

export default registerAs('monitoredIps', (): MonitoredIpsConfig => {
  const envMonitoredIps = process.env.MONITORED_IPS;
  let targetsToUse: MonitoredIpTarget[] = []; // Default to empty array

  if (envMonitoredIps && envMonitoredIps.trim() !== '') {
    targetsToUse = envMonitoredIps
      .split(',')
      .map((ip) => ip.trim())
      .filter((ip) => ip.length > 0); // Ensure no empty strings from multiple commas
  }

  return {
    targets: targetsToUse,
  };
});
