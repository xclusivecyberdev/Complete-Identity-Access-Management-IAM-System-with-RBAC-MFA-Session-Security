import twilio from 'twilio';
import { config } from '../config';
import { logger } from '../utils/logger';

export class SMSService {
  private client: twilio.Twilio;

  constructor() {
    if (config.twilio.accountSid && config.twilio.authToken) {
      this.client = twilio(config.twilio.accountSid, config.twilio.authToken);
    } else {
      logger.warn('Twilio credentials not configured - SMS functionality will not work');
    }
  }

  /**
   * Send SMS OTP
   */
  async sendOTP(phoneNumber: string, code: string): Promise<void> {
    if (!this.client) {
      logger.error('Twilio client not initialized');
      throw new Error('SMS service not configured');
    }

    try {
      await this.client.messages.create({
        body: `Your ${config.app.name} verification code is: ${code}\n\nThis code will expire in 10 minutes.\n\nIf you didn't request this code, please ignore this message.`,
        from: config.twilio.phoneNumber,
        to: phoneNumber,
      });

      logger.info('SMS OTP sent', { phoneNumber });
    } catch (error) {
      logger.error('Failed to send SMS OTP', { phoneNumber, error });
      throw new Error('Failed to send SMS OTP');
    }
  }

  /**
   * Send security alert via SMS
   */
  async sendSecurityAlert(phoneNumber: string, alertMessage: string): Promise<void> {
    if (!this.client) {
      logger.error('Twilio client not initialized');
      throw new Error('SMS service not configured');
    }

    try {
      await this.client.messages.create({
        body: `Security Alert from ${config.app.name}:\n\n${alertMessage}\n\nIf this wasn't you, please secure your account immediately.`,
        from: config.twilio.phoneNumber,
        to: phoneNumber,
      });

      logger.info('Security alert SMS sent', { phoneNumber });
    } catch (error) {
      logger.error('Failed to send security alert SMS', { phoneNumber, error });
      throw new Error('Failed to send security alert SMS');
    }
  }

  /**
   * Verify phone number format
   */
  isValidPhoneNumber(phoneNumber: string): boolean {
    // E.164 format: +[country code][number]
    const e164Regex = /^\+[1-9]\d{1,14}$/;
    return e164Regex.test(phoneNumber);
  }
}

export const smsService = new SMSService();
