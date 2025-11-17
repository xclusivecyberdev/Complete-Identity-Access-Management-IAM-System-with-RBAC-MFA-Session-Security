import bcrypt from 'bcrypt';
import crypto from 'crypto';
import { config } from '../config';

export class CryptoUtils {
  /**
   * Hash a password using bcrypt
   */
  static async hashPassword(password: string): Promise<string> {
    return await bcrypt.hash(password, config.security.bcryptRounds);
  }

  /**
   * Verify a password against a hash
   */
  static async verifyPassword(password: string, hash: string): Promise<boolean> {
    return await bcrypt.compare(password, hash);
  }

  /**
   * Generate a secure random token
   */
  static generateToken(length: number = 32): string {
    return crypto.randomBytes(length).toString('hex');
  }

  /**
   * Generate a random numeric code
   */
  static generateNumericCode(length: number = 6): string {
    const min = Math.pow(10, length - 1);
    const max = Math.pow(10, length) - 1;
    return Math.floor(Math.random() * (max - min + 1) + min).toString();
  }

  /**
   * Generate backup codes
   */
  static generateBackupCodes(count: number = 10): string[] {
    const codes: string[] = [];
    for (let i = 0; i < count; i++) {
      const code = this.generateToken(8).substring(0, 8).toUpperCase();
      codes.push(`${code.substring(0, 4)}-${code.substring(4, 8)}`);
    }
    return codes;
  }

  /**
   * Hash a backup code for storage
   */
  static hashBackupCode(code: string): string {
    return crypto.createHash('sha256').update(code).digest('hex');
  }

  /**
   * Create a hash of sensitive data
   */
  static createHash(data: string, algorithm: string = 'sha256'): string {
    return crypto.createHash(algorithm).update(data).digest('hex');
  }

  /**
   * Generate a device fingerprint from request data
   */
  static generateDeviceFingerprint(userAgent: string, ip: string, additionalData?: string): string {
    const data = `${userAgent}|${ip}|${additionalData || ''}`;
    return this.createHash(data);
  }

  /**
   * Generate PKCE code verifier
   */
  static generateCodeVerifier(): string {
    return this.generateToken(32);
  }

  /**
   * Generate PKCE code challenge
   */
  static generateCodeChallenge(verifier: string, method: 'plain' | 'S256' = 'S256'): string {
    if (method === 'plain') {
      return verifier;
    }
    return crypto
      .createHash('sha256')
      .update(verifier)
      .digest('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }

  /**
   * Verify PKCE code challenge
   */
  static verifyCodeChallenge(verifier: string, challenge: string, method: 'plain' | 'S256' = 'S256'): boolean {
    const expectedChallenge = this.generateCodeChallenge(verifier, method);
    return expectedChallenge === challenge;
  }

  /**
   * Generate client secret for OAuth2 clients
   */
  static generateClientSecret(): string {
    return `cs_${this.generateToken(32)}`;
  }

  /**
   * Generate API key
   */
  static generateApiKey(): { key: string; hash: string; prefix: string } {
    const key = `sk_${this.generateToken(32)}`;
    const hash = this.createHash(key);
    const prefix = key.substring(0, 10);
    return { key, hash, prefix };
  }
}
