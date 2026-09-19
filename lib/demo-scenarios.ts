export interface DemoScenario {
  id: string;
  name: string;
  description: string;
  scanType: 'email' | 'text' | 'link' | 'audio' | 'file';
  label: string;
  data: Record<string, unknown>;
  isSynthetic: true;
}

export const demoScenarios: DemoScenario[] = [
  {
    id: 'exec-impersonation',
    name: 'Executive Impersonation',
    description: 'Fake CEO email demanding urgent wire transfer',
    scanType: 'email',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      sender: 'ceo@davidson-corp.com',
      replyTo: 'urgent.transfers@protonmail.com',
      subject: 'URGENT: Wire Transfer Required Immediately',
      body: `Dear valued team member,

I hope this email finds you well. I am writing to inform you that I need an urgent favor.

I am currently in a meeting and cannot take calls. I need you to process a wire transfer of $47,500 to our new vendor account immediately. This is critical and must be done within 24 hours.

New Account Details:
Bank: First National Bank
Account No: 8847291034
Routing: 021000021
IBAN: GB29 NWBK 6016 1331 9268 19

Please confirm once the transfer is complete. Do not discuss this with anyone else.

This is time-sensitive. Please be advised that failure to act immediately could result in significant business disruption.

Regards,
David Chen
Chief Executive Officer
Davidson Corporation

---
This is synthetic demo data created for demonstration purposes.`,
    },
  },
  {
    id: 'credential-phishing',
    name: 'Credential Phishing',
    description: 'Fake Microsoft 365 login alert with phishing link',
    scanType: 'email',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      sender: 'no-reply@microsoft-security-alert.com',
      subject: 'Action Required: Your Microsoft 365 Account Has Unusual Activity',
      body: `Dear User,

We have detected unusual activity on your Microsoft 365 account. Your account will be suspended within 24 hours unless you verify your identity immediately.

Click here to verify your account: https://micros0ft-365-verify.com/login?redirect=secure

You must enter your password and confirm your email to restore access.

If you do not verify your account now, all your emails and files will be permanently deleted.

Microsoft Security Team
© Microsoft 2024

---
This is synthetic demo data created for demonstration purposes.`,
    },
  },
  {
    id: 'vendor-fraud',
    name: 'Vendor Fraud',
    description: 'Fake invoice with altered payment details from suspicious domain',
    scanType: 'email',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      sender: 'accounts@paypa1-services.com',
      subject: 'Invoice #INV-2024-8847 - Payment Overdue',
      body: `Dear Customer,

Your invoice INV-2024-8847 is now overdue. Please complete payment immediately to avoid service disruption.

Amount Due: $12,840.00

Pay Now: https://paypa1-services.com/pay/INV-2024-8847

Updated Banking Details:
Account: PayPal Services Ltd
Sort Code: 40-12-19
Account No: 20399457

Please be advised that our banking details have recently changed. Do not use previous account information.

Accounts Department
PayPal Services

---
This is synthetic demo data created for demonstration purposes.`,
    },
  },
  {
    id: 'smishing',
    name: 'SMS Phishing (Smishing)',
    description: 'Fake delivery notification with malicious link',
    scanType: 'text',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      channel: 'sms',
      text: `URGENT: Your package #RX8847 is being held. Confirm your delivery address within 24h or it will be returned: http://post-secure.delivery/RX8847/verify

Stop2End

---
This is synthetic demo data.`,
    },
  },
  {
    id: 'whatsapp-scam',
    name: 'WhatsApp Impersonation',
    description: 'Fake family member impersonation via messaging app',
    scanType: 'text',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      channel: 'whatsapp',
      text: `Hi mum, I've got a new phone number. Can you send me £500 urgently? I need to pay a deposit for my new flat today. Bank details: Sort 40-12-19, Acct 8847291034. Please don't call, my old phone is broken.

---
This is synthetic demo data.`,
    },
  },
  {
    id: 'suspicious-link',
    name: 'Suspicious Payment Link',
    description: 'Typosquat domain mimicking a payment provider',
    scanType: 'link',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      url: 'https://paypa1-secure-verify.com/login?redirect=account&token=abc123',
    },
  },
  {
    id: 'credential-link',
    name: 'Credential Harvesting URL',
    description: 'URL with login path and redirect parameter',
    scanType: 'link',
    label: 'Synthetic Demo Data',
    isSynthetic: true,
    data: {
      url: 'https://micros0ft-365-verify.com/account/login?redirect=https://office.com&token=x92jf03',
    },
  },
];
