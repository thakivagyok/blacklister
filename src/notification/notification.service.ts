import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { OnEvent } from '@nestjs/event-emitter';
import NotifmeSdk, { SendRequest } from 'notifme-sdk'; // Removed NotifmeSdkConfig
import { AppNotifmeConfig } from '../config/notifme.config';
import { IpNewlyListedEvent } from '../events/ip-newly-listed.event';
import { IpClearedEvent } from '../events/ip-cleared.event';
import { IpListingChangedEvent } from '../events/ip-listing-changed.event';
import * as ejs from 'ejs';
import * as path from 'path';
import * as fs from 'fs/promises'; // Using fs.promises for async file reading

@Injectable()
export class NotificationService implements OnModuleInit {
  private readonly logger = new Logger(NotificationService.name);
  private notifmeSdk: any; // Simplified from any | undefined
  private notifmeConfig: AppNotifmeConfig;

  constructor(private readonly configService: ConfigService) {
    const notifmeConfig = this.configService.get<AppNotifmeConfig>('notifme');
    if (!notifmeConfig) {
      this.logger.error(
        'CRITICAL: Notifme configuration ("notifme") is missing. NotificationService cannot operate.',
      );
      throw new Error(
        'Notifme configuration ("notifme") is missing. Check your application configuration.',
      );
    }
    this.notifmeConfig = notifmeConfig;
  }

  onModuleInit() {
    if (
      this.notifmeConfig &&
      // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
      Object.keys(this.notifmeConfig.channels || {}).length > 0
    ) {
      // Type assertion as we've checked notifmeConfig and its channels
      // Using 'as any' because @types/notifme-sdk doesn't exist
      // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call
      this.notifmeSdk = new NotifmeSdk(this.notifmeConfig);
      this.logger.log('Notifme SDK initialized.');
    } else {
      this.logger.warn(
        'Notifme SDK not initialized due to missing or empty channel configuration.',
      );
    }
  }

  @OnEvent('ip.newly_listed')
  async handleIpNewlyListed(event: IpNewlyListedEvent) {
    this.logger.log(
      `Handling ip.newly_listed event for IP: ${event.ipAddress}`,
    );
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (!this.notifmeSdk || !this.notifmeConfig?.channels) {
      this.logger.warn(
        'Notifme SDK not initialized or no channels configured. Skipping notification.',
      );
      return;
    }

    const { ipAddress } = event;

    // Email Notification
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (this.notifmeConfig.channels.email) {
      const emailToAddresses = this.notifmeConfig.emailToAddresses;
      if (emailToAddresses && emailToAddresses.length > 0) {
        const emailHtml = await this._renderTemplate(
          'email/ip-newly-listed.ejs',
          event,
        );
        for (const recipient of emailToAddresses) {
          try {
            const emailRequest: SendRequest = {
              email: {
                from:
                  this.configService.get<string>('NOTIFME_EMAIL_FROM') ||
                  'noreply@example.com', // Fallback
                to: recipient, // Use individual recipient
                subject: `IP Blacklist Alert: ${ipAddress} Newly Listed`,
                html: emailHtml,
              },
            };
            // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
            const result = await this.notifmeSdk.send(emailRequest);
            this.logger.log(
              `"Newly Listed" email notification sent to ${recipient} for ${ipAddress}. Result: ${JSON.stringify(result)}`,
            );
          } catch (error: unknown) {
            const errorMessage =
              error instanceof Error ? error.message : String(error);
            const stack = error instanceof Error ? error.stack : undefined;
            this.logger.error(
              `Error sending "Newly Listed" email to ${recipient} for ${ipAddress}: ${errorMessage}`,
              stack,
            );
            // Continue to next recipient
          }
        }
      } else {
        this.logger.warn(
          `No email recipients configured in NOTIFME_EMAIL_TO for "Newly Listed" event for IP: ${ipAddress}. Skipping email notification.`,
        );
      }
    }

    // Slack Notification
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (this.notifmeConfig.channels.slack?.providers[0]?.webhookUrl) {
      try {
        const slackRequest: SendRequest = {
          slack: {
            // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-assignment
            to: this.notifmeConfig.channels.slack.providers[0].webhookUrl,
            text: `IP Newly Listed: ${ipAddress} on RBL ${event.listedRbls.length > 0 ? event.listedRbls[0].rblDomain : 'N/A'}`, // Fallback text
            blocks: [
              {
                type: 'header',
                text: {
                  type: 'plain_text',
                  text: '🚨 IP Newly Listed',
                  emoji: true,
                },
              },
              {
                type: 'section',
                fields: [
                  {
                    type: 'mrkdwn',
                    text: `*IP Address:*\n\`${ipAddress}\``,
                  },
                  {
                    type: 'mrkdwn',
                    text: `*RBL:*\n${event.listedRbls.length > 0 ? event.listedRbls[0].rblDomain : 'N/A'}`,
                  },
                ],
              },
              {
                type: 'section',
                text: {
                  type: 'mrkdwn',
                  text: `*Details:*\n${event.listedRbls.length > 0 ? event.listedRbls[0].errorMessage || event.listedRbls[0].txtRecords?.join('; ') || 'N/A' : 'N/A'}`,
                },
              },
              {
                type: 'divider',
              },
              {
                type: 'context',
                elements: [
                  {
                    type: 'mrkdwn',
                    text: `Timestamp: ${new Date(event.eventTimestamp).toUTCString()}`,
                  },
                ],
              },
            ],
          },
        };
        // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
        const result = await this.notifmeSdk.send(slackRequest);
        this.logger.log(
          `"Newly Listed" Slack notification sent for ${ipAddress}. Result: ${JSON.stringify(result)}`,
        );
      } catch (error: unknown) {
        const errorMessage =
          error instanceof Error ? error.message : String(error);
        const stack = error instanceof Error ? error.stack : undefined;
        this.logger.error(
          `Error sending "Newly Listed" Slack notification for ${ipAddress}: ${errorMessage}`,
          stack,
        );
      }
    }
  }

  @OnEvent('ip.cleared')
  async handleIpCleared(event: IpClearedEvent) {
    this.logger.log(`Handling ip.cleared event for IP: ${event.ipAddress}`);
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (!this.notifmeSdk || !this.notifmeConfig?.channels) {
      this.logger.warn(
        'Notifme SDK not initialized or no channels configured. Skipping notification.',
      );
      return;
    }
    const { ipAddress } = event;

    // Email Notification
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (this.notifmeConfig.channels.email) {
      const emailToAddresses = this.notifmeConfig.emailToAddresses;
      if (emailToAddresses && emailToAddresses.length > 0) {
        const emailHtml = await this._renderTemplate(
          'email/ip-cleared.ejs',
          event,
        );
        for (const recipient of emailToAddresses) {
          try {
            const emailRequest: SendRequest = {
              email: {
                from:
                  this.configService.get<string>('NOTIFME_EMAIL_FROM') ||
                  'noreply@example.com', // Fallback
                to: recipient, // Use individual recipient
                subject: `IP Blacklist Alert: ${ipAddress} Cleared`,
                html: emailHtml,
              },
            };
            // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
            const result = await this.notifmeSdk.send(emailRequest);
            this.logger.log(
              `"Cleared" email notification sent to ${recipient} for ${ipAddress}. Result: ${JSON.stringify(result)}`,
            );
          } catch (error: unknown) {
            const errorMessage =
              error instanceof Error ? error.message : String(error);
            const stack = error instanceof Error ? error.stack : undefined;
            this.logger.error(
              `Error sending "Cleared" email to ${recipient} for ${ipAddress}: ${errorMessage}`,
              stack,
            );
            // Continue to next recipient
          }
        }
      } else {
        this.logger.warn(
          `No email recipients configured in NOTIFME_EMAIL_TO for "Cleared" event for IP: ${ipAddress}. Skipping email notification.`,
        );
      }
    }

    // Slack Notification
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (this.notifmeConfig.channels.slack?.providers[0]?.webhookUrl) {
      try {
        const slackRequest: SendRequest = {
          slack: {
            // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-assignment
            to: this.notifmeConfig.channels.slack.providers[0].webhookUrl,
            text: `IP Cleared: ${ipAddress}`, // Fallback text
            blocks: [
              {
                type: 'header',
                text: {
                  type: 'plain_text',
                  text: '✅ IP Cleared',
                  emoji: true,
                },
              },
              {
                type: 'section',
                fields: [
                  {
                    type: 'mrkdwn',
                    text: `*IP Address:*\n\`${ipAddress}\``,
                  },
                ],
              },
              {
                type: 'divider',
              },
              {
                type: 'context',
                elements: [
                  {
                    type: 'mrkdwn',
                    text: `Timestamp: ${new Date(event.eventTimestamp).toUTCString()}`,
                  },
                ],
              },
            ],
          },
        };
        // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
        const result = await this.notifmeSdk.send(slackRequest);
        this.logger.log(
          `"Cleared" Slack notification sent for ${ipAddress}. Result: ${JSON.stringify(result)}`,
        );
      } catch (error: unknown) {
        const errorMessage =
          error instanceof Error ? error.message : String(error);
        const stack = error instanceof Error ? error.stack : undefined;
        this.logger.error(
          `Error sending "Cleared" Slack notification for ${ipAddress}: ${errorMessage}`,
          stack,
        );
      }
    }
  }

  @OnEvent('ip.listing_changed')
  async handleIpListingChanged(event: IpListingChangedEvent) {
    this.logger.log(
      `Handling ip.listing_changed event for IP: ${event.ipAddress}`,
    );
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (!this.notifmeSdk || !this.notifmeConfig?.channels) {
      this.logger.warn(
        'Notifme SDK not initialized or no channels configured. Skipping notification.',
      );
      return;
    }

    const {
      ipAddress,
      newlyListedOnRbls,
      newlyClearedFromRbls,
      currentlyListedOnRbls,
    } = event;

    // Email Notification
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (this.notifmeConfig.channels.email) {
      const emailToAddresses = this.notifmeConfig.emailToAddresses;
      if (emailToAddresses && emailToAddresses.length > 0) {
        const emailHtml = await this._renderTemplate(
          'email/ip-listing-changed.ejs', // Updated template name
          event,
        );
        for (const recipient of emailToAddresses) {
          try {
            const emailRequest: SendRequest = {
              email: {
                from:
                  this.configService.get<string>('NOTIFME_EMAIL_FROM') ||
                  'noreply@example.com',
                to: recipient,
                subject: `IP Blacklist Update: ${ipAddress} Listing Changed`, // Updated subject
                html: emailHtml,
              },
            };
            // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
            const result = await this.notifmeSdk.send(emailRequest);
            this.logger.log(
              `"Listing Changed" email notification sent to ${recipient} for ${ipAddress}. Result: ${JSON.stringify(result)}`, // Updated log
            );
          } catch (error: unknown) {
            const errorMessage =
              error instanceof Error ? error.message : String(error);
            const stack = error instanceof Error ? error.stack : undefined;
            this.logger.error(
              `Error sending "Listing Changed" email to ${recipient} for ${ipAddress}: ${errorMessage}`, // Updated log
              stack,
            );
          }
        }
      } else {
        this.logger.warn(
          `No email recipients configured for "Listing Changed" event for IP: ${ipAddress}. Skipping email notification.`, // Updated log
        );
      }
    }

    // Slack Notification
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    if (this.notifmeConfig.channels.slack?.providers[0]?.webhookUrl) {
      try {
        const newlyListedText = newlyListedOnRbls
          .map((r) => r.rblDomain)
          .join(', ');
        const newlyClearedText = newlyClearedFromRbls
          .map((r) => r.rblDomain)
          .join(', ');
        const currentlyListedText = currentlyListedOnRbls
          .map((r) => r.rblDomain)
          .join(', ');

        let fallbackText = `IP Listing Changed: ${ipAddress}.`;
        if (newlyListedText)
          fallbackText += ` Newly listed on: ${newlyListedText}.`;
        if (newlyClearedText)
          fallbackText += ` Newly cleared from: ${newlyClearedText}.`;
        fallbackText += ` Currently listed on: ${currentlyListedText}.`;

        const blocks: any[] = [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              text: '🔄 IP Listing Changed',
              emoji: true,
            },
          },
          {
            type: 'section',
            fields: [
              {
                type: 'mrkdwn',
                text: `*IP Address:*\n\`${ipAddress}\``,
              },
            ],
          },
        ];

        if (newlyListedOnRbls.length > 0) {
          blocks.push({
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Newly Listed On RBLs:*\n${newlyListedText}`,
            },
          });
        }

        if (newlyClearedFromRbls.length > 0) {
          blocks.push({
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Newly Cleared From RBLs:*\n${newlyClearedText}`,
            },
          });
        }

        blocks.push({
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Currently Listed On RBLs:*\n${currentlyListedText || 'None (should be fully cleared)'}`,
          },
        });

        blocks.push({ type: 'divider' });
        blocks.push({
          type: 'context',
          elements: [
            {
              type: 'mrkdwn',
              text: `Timestamp: ${new Date(event.eventTimestamp).toUTCString()}`,
            },
          ],
        });

        const slackRequest: SendRequest = {
          slack: {
            // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-assignment
            to: this.notifmeConfig.channels.slack.providers[0].webhookUrl,
            text: fallbackText,
            blocks: blocks,
          },
        };
        // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
        const result = await this.notifmeSdk.send(slackRequest);
        this.logger.log(
          `"Listing Changed" Slack notification sent for ${ipAddress}. Result: ${JSON.stringify(result)}`, // Updated log
        );
      } catch (error: unknown) {
        const errorMessage =
          error instanceof Error ? error.message : String(error);
        const stack = error instanceof Error ? error.stack : undefined;
        this.logger.error(
          `Error sending "Listing Changed" Slack notification for ${ipAddress}: ${errorMessage}`, // Updated log
          stack,
        );
      }
    }
  }

  private async _renderTemplate(
    templateName: string,
    data: any, // eslint-disable-line @typescript-eslint/no-explicit-any
  ): Promise<string> {
    // Construct path to templates. Assumes a 'templates/notifications' directory at the root of src.
    // Adjust path as needed.
    const templateDir = path.join(
      __dirname,
      '..',
      'templates',
      'notifications',
    );
    // Ensure the templates directory exists, or handle this more gracefully
    // For now, assuming it will exist.
    const templatePath = path.join(templateDir, templateName);
    try {
      const templateContent = await fs.readFile(templatePath, 'utf-8');
      return ejs.render(templateContent, data);
    } catch (error: unknown) {
      const errorMessage =
        error instanceof Error ? error.message : String(error);
      const stack = error instanceof Error ? error.stack : undefined;
      this.logger.error(
        `Error rendering template ${templateName}: ${errorMessage}`,
        stack,
      );
      throw error; // Re-throw to be caught by the calling handler
    }
  }
}
