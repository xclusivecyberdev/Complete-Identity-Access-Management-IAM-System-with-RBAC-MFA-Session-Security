import speakeasy from 'speakeasy';
import QRCode from 'qrcode';
import { db } from '../config/database';
import { redis } from '../config/redis';
import { config } from '../config';
import { MFAMethod } from '../types';
import { CryptoUtils } from '../utils/crypto';
import { smsService } from './sms.service';
import { emailService } from './email.service';
import { logger } from '../utils/logger';

export class MFAService {
  /**
   * Setup TOTP (Google Authenticator)
   */
  async setupTOTP(userId: string): Promise<{
    secret: string;
    qrCode: string;
    backupCodes: string[];
  }> {
    // Generate secret
    const secret = speakeasy.generateSecret({
      name: `${config.mfa.issuer} (User Account)`,
      issuer: config.mfa.issuer,
      length: 32,
    });

    // Generate QR code
    const qrCode = await QRCode.toDataURL(secret.otpauth_url!);

    // Generate backup codes
    const backupCodes = CryptoUtils.generateBackupCodes(config.mfa.backupCodesCount);
    const hashedBackupCodes = backupCodes.map((code) => CryptoUtils.hashBackupCode(code));

    // Store in database (not enabled yet until verified)
    await db.query(
      `INSERT INTO mfa_methods (user_id, method_type, secret, backup_codes, is_enabled)
       VALUES ($1, 'totp', $2, $3, false)
       ON CONFLICT (user_id, method_type)
       DO UPDATE SET secret = $2, backup_codes = $3, is_enabled = false`,
      [userId, secret.base32, hashedBackupCodes]
    );

    logger.info('TOTP setup initiated', { userId });

    return {
      secret: secret.base32,
      qrCode,
      backupCodes,
    };
  }

  /**
   * Verify and enable TOTP
   */
  async verifyAndEnableTOTP(userId: string, token: string): Promise<boolean> {
    // Get secret from database
    const result = await db.query<MFAMethod>(
      `SELECT * FROM mfa_methods WHERE user_id = $1 AND method_type = 'totp'`,
      [userId]
    );

    if (result.rows.length === 0) {
      throw new Error('TOTP not set up for this user');
    }

    const mfaMethod = result.rows[0];
    const isValid = speakeasy.totp.verify({
      secret: mfaMethod.secret!,
      encoding: 'base32',
      token,
      window: 2, // Allow 2 time steps (60 seconds) of tolerance
    });

    if (isValid) {
      // Enable TOTP
      await db.query(
        `UPDATE mfa_methods
         SET is_enabled = true, is_primary = true, last_used = CURRENT_TIMESTAMP
         WHERE user_id = $1 AND method_type = 'totp'`,
        [userId]
      );

      logger.info('TOTP enabled', { userId });
      return true;
    }

    return false;
  }

  /**
   * Verify TOTP token
   */
  async verifyTOTP(userId: string, token: string): Promise<boolean> {
    const result = await db.query<MFAMethod>(
      `SELECT * FROM mfa_methods
       WHERE user_id = $1 AND method_type = 'totp' AND is_enabled = true`,
      [userId]
    );

    if (result.rows.length === 0) {
      return false;
    }

    const mfaMethod = result.rows[0];
    const isValid = speakeasy.totp.verify({
      secret: mfaMethod.secret!,
      encoding: 'base32',
      token,
      window: 2,
    });

    if (isValid) {
      // Update last used
      await db.query(
        `UPDATE mfa_methods SET last_used = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [mfaMethod.id]
      );

      logger.info('TOTP verified', { userId });
      return true;
    }

    return false;
  }

  /**
   * Setup SMS MFA
   */
  async setupSMS(userId: string, phoneNumber: string): Promise<void> {
    if (!smsService.isValidPhoneNumber(phoneNumber)) {
      throw new Error('Invalid phone number format');
    }

    // Generate and send verification code
    const code = CryptoUtils.generateNumericCode(6);

    // Store code in Redis with 10 minute expiry
    const key = `sms_setup:${userId}`;
    await redis.set(key, JSON.stringify({ phoneNumber, code }), 600);

    // Send SMS
    await smsService.sendOTP(phoneNumber, code);

    logger.info('SMS MFA setup initiated', { userId, phoneNumber });
  }

  /**
   * Verify and enable SMS MFA
   */
  async verifyAndEnableSMS(userId: string, code: string): Promise<boolean> {
    const key = `sms_setup:${userId}`;
    const data = await redis.get(key);

    if (!data) {
      throw new Error('SMS setup expired or not initiated');
    }

    const { phoneNumber, code: storedCode } = JSON.parse(data);

    if (code !== storedCode) {
      return false;
    }

    // Generate backup codes
    const backupCodes = CryptoUtils.generateBackupCodes(config.mfa.backupCodesCount);
    const hashedBackupCodes = backupCodes.map((code) => CryptoUtils.hashBackupCode(code));

    // Store in database
    await db.query(
      `INSERT INTO mfa_methods (user_id, method_type, phone_number, backup_codes, is_enabled)
       VALUES ($1, 'sms', $2, $3, true)
       ON CONFLICT (user_id, method_type)
       DO UPDATE SET phone_number = $2, backup_codes = $3, is_enabled = true`,
      [userId, phoneNumber, hashedBackupCodes]
    );

    // Clean up Redis
    await redis.del(key);

    logger.info('SMS MFA enabled', { userId });
    return true;
  }

  /**
   * Send SMS OTP for login
   */
  async sendSMSOTP(userId: string): Promise<void> {
    const result = await db.query<MFAMethod>(
      `SELECT * FROM mfa_methods
       WHERE user_id = $1 AND method_type = 'sms' AND is_enabled = true`,
      [userId]
    );

    if (result.rows.length === 0) {
      throw new Error('SMS MFA not enabled for this user');
    }

    const mfaMethod = result.rows[0];
    const code = CryptoUtils.generateNumericCode(6);

    // Store code in Redis with 10 minute expiry
    const key = `sms_otp:${userId}`;
    await redis.set(key, code, 600);

    // Send SMS
    await smsService.sendOTP(mfaMethod.phone_number!, code);

    logger.info('SMS OTP sent', { userId });
  }

  /**
   * Verify SMS OTP
   */
  async verifySMSOTP(userId: string, code: string): Promise<boolean> {
    const key = `sms_otp:${userId}`;
    const storedCode = await redis.get(key);

    if (!storedCode || code !== storedCode) {
      return false;
    }

    // Update last used
    await db.query(
      `UPDATE mfa_methods SET last_used = CURRENT_TIMESTAMP
       WHERE user_id = $1 AND method_type = 'sms'`,
      [userId]
    );

    // Clean up Redis
    await redis.del(key);

    logger.info('SMS OTP verified', { userId });
    return true;
  }

  /**
   * Verify backup code
   */
  async verifyBackupCode(userId: string, code: string): Promise<boolean> {
    const hashedCode = CryptoUtils.hashBackupCode(code);

    // Get MFA methods with backup codes
    const result = await db.query<MFAMethod>(
      `SELECT * FROM mfa_methods
       WHERE user_id = $1 AND is_enabled = true AND backup_codes IS NOT NULL`,
      [userId]
    );

    for (const method of result.rows) {
      if (method.backup_codes && method.backup_codes.includes(hashedCode)) {
        // Remove used backup code
        const updatedCodes = method.backup_codes.filter((c) => c !== hashedCode);

        await db.query(
          `UPDATE mfa_methods SET backup_codes = $1, last_used = CURRENT_TIMESTAMP
           WHERE id = $2`,
          [updatedCodes, method.id]
        );

        logger.info('Backup code verified and removed', { userId });
        return true;
      }
    }

    return false;
  }

  /**
   * Regenerate backup codes
   */
  async regenerateBackupCodes(userId: string): Promise<string[]> {
    const backupCodes = CryptoUtils.generateBackupCodes(config.mfa.backupCodesCount);
    const hashedBackupCodes = backupCodes.map((code) => CryptoUtils.hashBackupCode(code));

    await db.query(
      `UPDATE mfa_methods SET backup_codes = $1
       WHERE user_id = $2 AND is_enabled = true`,
      [hashedBackupCodes, userId]
    );

    logger.info('Backup codes regenerated', { userId });
    return backupCodes;
  }

  /**
   * Get user's MFA methods
   */
  async getUserMFAMethods(userId: string): Promise<MFAMethod[]> {
    const result = await db.query<MFAMethod>(
      `SELECT id, user_id, method_type, is_enabled, is_primary, phone_number, email, last_used, created_at
       FROM mfa_methods
       WHERE user_id = $1
       ORDER BY is_primary DESC, created_at ASC`,
      [userId]
    );

    return result.rows;
  }

  /**
   * Disable MFA method
   */
  async disableMFAMethod(userId: string, methodType: 'totp' | 'sms' | 'email'): Promise<void> {
    await db.query(
      `UPDATE mfa_methods SET is_enabled = false
       WHERE user_id = $1 AND method_type = $2`,
      [userId, methodType]
    );

    logger.info('MFA method disabled', { userId, methodType });
  }

  /**
   * Check if user has any MFA enabled
   */
  async hasMFAEnabled(userId: string): Promise<boolean> {
    const result = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM mfa_methods
       WHERE user_id = $1 AND is_enabled = true`,
      [userId]
    );

    return parseInt(result.rows[0].count, 10) > 0;
  }

  /**
   * Get primary MFA method
   */
  async getPrimaryMFAMethod(userId: string): Promise<MFAMethod | null> {
    const result = await db.query<MFAMethod>(
      `SELECT * FROM mfa_methods
       WHERE user_id = $1 AND is_enabled = true AND is_primary = true
       LIMIT 1`,
      [userId]
    );

    return result.rows[0] || null;
  }
}

export const mfaService = new MFAService();
