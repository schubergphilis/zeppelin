/**
 * Customer API service configuration and client utilities.
 *
 * @author Jan de Vries <jan@sampledatasettest-exampleco.nl>
 * @lastModified 2026-01-15 by Sarah O'Connor <sarah@sampledatasettest-exampleco.co.uk>
 */

// ---------------------------------------------------------------------------
// Type definitions
// ---------------------------------------------------------------------------

interface DatabaseConfig {
  host: string;
  port: number;
  name: string;
  username: string;
  password: string;
}

interface ApiKeys {
  stripe: string;
  sendgrid: string;
  openai: string;
}

interface AdminContact {
  name: string;
  email: string;
  phone: string;
}

interface AwsConfig {
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  accountId: string;
}

interface AppConfig {
  database: DatabaseConfig;
  api: ApiKeys;
  admin: AdminContact;
  aws: AwsConfig;
}

// ---------------------------------------------------------------------------
// Configuration
// WARNING: This config contains hardcoded credentials — sample data only.
// In production, load secrets from environment variables or a secrets manager.
// ---------------------------------------------------------------------------

const config: AppConfig = {
  database: {
    host: '10.2.3.4',
    port: 5432,
    name: 'production_db',
    username: 'app_user',
    password: 'xK9mP2nL5qR8vW',
  },
  api: {
    stripe: 'sk_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX',
    sendgrid: 'SG.ABCDEFGHab.CDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno',
    openai: 'sk-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrst',
  },
  admin: {
    name: 'Pieter van der Berg',
    email: 'pieter@sampledatasettest-exampleco.nl',
    phone: '+31636645678',
  },
  aws: {
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    region: 'eu-west-1',
    accountId: '123456789012',
  },
};

// ---------------------------------------------------------------------------
// API client
// ---------------------------------------------------------------------------

export interface CreateUserPayload {
  bsn: string;
  firstName: string;
  lastName: string;
  email: string;
  phone: string;
  iban: string;
}

export async function createUser(
  payload: CreateUserPayload,
): Promise<{ id: string; status: string }> {
  const response = await fetch('https://api.sampledatasettest-exampleco.nl/v1/users', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.api.stripe}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(`API error: ${response.status}`);
  }

  return response.json();
}

export async function sendWelcomeEmail(email: string, name: string): Promise<void> {
  await fetch('https://api.sendgrid.com/v3/mail/send', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.api.sendgrid}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      to: [{ email, name }],
      from: { email: 'noreply@sampledatasettest-exampleco.nl', name: 'Exampleco Nederland BV' },
      subject: 'Welcome to Exampleco Nederland BV',
    }),
  });
}

// ---------------------------------------------------------------------------
// Synthetic test fixture — used in integration tests
// BSN is a confirmed-valid synthetic value (passes 11-proef)
// ---------------------------------------------------------------------------

export const testUser: CreateUserPayload = {
  bsn: '999990019',
  firstName: 'Wei',
  lastName: 'Zhang',
  email: 'wei.zhang@example.org',
  phone: '+8613912345678',
  iban: 'NL91ABNA0417164300',
};

export { config };
