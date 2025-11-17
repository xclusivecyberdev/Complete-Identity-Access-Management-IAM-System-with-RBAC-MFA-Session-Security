import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import { config } from '../config';
import { JWTPayload } from '../types';

export class JWTUtils {
  /**
   * Generate access token
   */
  static generateAccessToken(payload: Omit<JWTPayload, 'jti' | 'iat' | 'exp' | 'type'>): string {
    const jti = uuidv4();
    const tokenPayload: JWTPayload = {
      ...payload,
      jti,
      type: 'access',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + this.parseExpiry(config.jwt.accessExpiry),
    };

    return jwt.sign(tokenPayload, config.jwt.accessSecret);
  }

  /**
   * Generate refresh token
   */
  static generateRefreshToken(payload: Omit<JWTPayload, 'jti' | 'iat' | 'exp' | 'type'>): string {
    const jti = uuidv4();
    const tokenPayload: JWTPayload = {
      ...payload,
      jti,
      type: 'refresh',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + this.parseExpiry(config.jwt.refreshExpiry),
    };

    return jwt.sign(tokenPayload, config.jwt.refreshSecret);
  }

  /**
   * Verify access token
   */
  static verifyAccessToken(token: string): JWTPayload {
    try {
      const payload = jwt.verify(token, config.jwt.accessSecret) as JWTPayload;
      if (payload.type !== 'access') {
        throw new Error('Invalid token type');
      }
      return payload;
    } catch (error) {
      throw new Error('Invalid or expired access token');
    }
  }

  /**
   * Verify refresh token
   */
  static verifyRefreshToken(token: string): JWTPayload {
    try {
      const payload = jwt.verify(token, config.jwt.refreshSecret) as JWTPayload;
      if (payload.type !== 'refresh') {
        throw new Error('Invalid token type');
      }
      return payload;
    } catch (error) {
      throw new Error('Invalid or expired refresh token');
    }
  }

  /**
   * Decode token without verification
   */
  static decode(token: string): JWTPayload | null {
    try {
      return jwt.decode(token) as JWTPayload;
    } catch (error) {
      return null;
    }
  }

  /**
   * Generate ID token for OpenID Connect
   */
  static generateIdToken(
    userId: string,
    email: string,
    username: string,
    clientId: string,
    nonce?: string
  ): string {
    const payload: any = {
      sub: userId,
      email,
      username,
      aud: clientId,
      iss: config.app.url,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
    };

    if (nonce) {
      payload.nonce = nonce;
    }

    return jwt.sign(payload, config.jwt.accessSecret);
  }

  /**
   * Parse expiry string to seconds
   */
  private static parseExpiry(expiry: string): number {
    const unit = expiry.slice(-1);
    const value = parseInt(expiry.slice(0, -1), 10);

    switch (unit) {
      case 's':
        return value;
      case 'm':
        return value * 60;
      case 'h':
        return value * 3600;
      case 'd':
        return value * 86400;
      default:
        return 900; // 15 minutes default
    }
  }
}
