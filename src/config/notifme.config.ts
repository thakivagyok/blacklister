import { registerAs } from '@nestjs/config';

// AppNotifmeConfig definition moved further down

// Define the type for the SMTP provider configuration object
type SmtpProviderConfigObject = {
  type: 'smtp';
  host: string;
  port: number;
  secure: boolean;
  auth: {
    user: string;
    pass: string;
  };
};

// Define local, more concrete types for the config structure
interface SlackWebhookProviderConfigObject {
  type: 'webhook';
  webhookUrl: string;
}

interface LocalChannelsConfig {
  email?: {
    providers: SmtpProviderConfigObject[];
  };
  slack?: {
    providers: SlackWebhookProviderConfigObject[];
  };
}

interface LocalNotifmeSdkConfigShape {
  useOnlyInMemoryQueue: boolean;
  channels: LocalChannelsConfig;
  logger?: typeof console; // Using typeof console for simplicity, can be refined
}

// Define our custom Notifme configuration type
export interface AppNotifmeConfig extends LocalNotifmeSdkConfigShape {
  emailToAddresses: string[];
}

export default registerAs('notifme', (): AppNotifmeConfig => {
  const smtpHost = process.env.NOTIFME_EMAIL_SMTP_HOST;
  const smtpUser = process.env.NOTIFME_EMAIL_SMTP_USER;
  const smtpPass = process.env.NOTIFME_EMAIL_SMTP_PASS;

  let emailChannelConfig: SmtpProviderConfigObject | undefined = undefined;

  if (smtpHost && smtpUser && smtpPass) {
    emailChannelConfig = {
      type: 'smtp' as const, // Added 'as const' for stricter type
      host: smtpHost,
      port: parseInt(process.env.NOTIFME_EMAIL_SMTP_PORT || '587', 10),
      secure: process.env.NOTIFME_EMAIL_SMTP_SECURE === 'true',
      auth: {
        user: smtpUser,
        pass: smtpPass,
      },
    };
  }
  // Use the local shape for the object we are constructing
  const notifmeConfigValues: LocalNotifmeSdkConfigShape = {
    useOnlyInMemoryQueue: process.env.NODE_ENV !== 'production',
    channels: {}, // This will be typed as LocalChannelsConfig
    // logger: console,
  };

  if (emailChannelConfig) {
    // Assigning to notifmeConfigValues.channels.email is now type-safe
    // based on LocalChannelsConfig
    notifmeConfigValues.channels.email = {
      providers: [emailChannelConfig],
    };
  }

  const slackWebhookUrl = process.env.NOTIFME_SLACK_WEBHOOK_URL;
  if (slackWebhookUrl) {
    notifmeConfigValues.channels.slack = {
      providers: [
        {
          type: 'webhook',
          webhookUrl: slackWebhookUrl,
        },
      ],
    };
  }

  const emailToEnv = process.env.NOTIFME_EMAIL_TO;
  const emailToAddresses: string[] = emailToEnv
    ? emailToEnv
        .split(',')
        .map((email) => email.trim())
        .filter((email) => email.length > 0)
    : [];

  return {
    ...notifmeConfigValues,
    emailToAddresses,
  };
});
