import { db } from '../config/database';
import { redis } from '../config/redis';
import { Session, DeviceInfo } from '../types';
import { JWTUtils } from '../utils/jwt';
import { CryptoUtils } from '../utils/crypto';
import { logger } from '../utils/logger';
import { config } from '../config';

export class SessionService {
  /**
   * Create a new session
   */
  async createSession(
    userId: string,
    email: string,
    username: string,
    roles: string[],
    permissions: string[],
    deviceInfo: DeviceInfo
  ): Promise<{ accessToken: string; refreshToken: string; expiresIn: number }> {
    // Generate tokens
    const accessToken = JWTUtils.generateAccessToken({
      sub: userId,
      email,
      username,
      roles,
      permissions,
    });

    const refreshToken = JWTUtils.generateRefreshToken({
      sub: userId,
      email,
      username,
      roles,
      permissions,
    });

    // Decode tokens to get JTI
    const accessPayload = JWTUtils.decode(accessToken);
    const refreshPayload = JWTUtils.decode(refreshToken);

    // Calculate expiration
    const expiresAt = new Date(refreshPayload!.exp * 1000);

    // Store session in database
    await db.query(
      `INSERT INTO sessions
      (user_id, refresh_token, access_token_jti, device_fingerprint, ip_address,
       user_agent, country, city, expires_at)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        userId,
        refreshToken,
        accessPayload!.jti,
        deviceInfo.fingerprint,
        deviceInfo.ip,
        deviceInfo.userAgent,
        deviceInfo.country,
        deviceInfo.city,
        expiresAt,
      ]
    );

    // Cache session in Redis for faster lookups
    const sessionKey = `session:${userId}:${refreshPayload!.jti}`;
    await redis.set(
      sessionKey,
      JSON.stringify({
        userId,
        deviceFingerprint: deviceInfo.fingerprint,
        ipAddress: deviceInfo.ip,
      }),
      Math.floor((expiresAt.getTime() - Date.now()) / 1000)
    );

    logger.info('Session created', { userId, deviceFingerprint: deviceInfo.fingerprint });

    return {
      accessToken,
      refreshToken,
      expiresIn: accessPayload!.exp - Math.floor(Date.now() / 1000),
    };
  }

  /**
   * Refresh access token
   */
  async refreshAccessToken(refreshToken: string): Promise<{
    accessToken: string;
    expiresIn: number;
  }> {
    // Verify refresh token
    const payload = JWTUtils.verifyRefreshToken(refreshToken);

    // Check if session exists and is active
    const result = await db.query<Session>(
      `SELECT * FROM sessions
       WHERE refresh_token = $1 AND is_active = true AND expires_at > CURRENT_TIMESTAMP`,
      [refreshToken]
    );

    if (result.rows.length === 0) {
      throw new Error('Invalid or expired session');
    }

    const session = result.rows[0];

    // Generate new access token
    const accessToken = JWTUtils.generateAccessToken({
      sub: payload.sub,
      email: payload.email,
      username: payload.username,
      roles: payload.roles,
      permissions: payload.permissions,
    });

    const accessPayload = JWTUtils.decode(accessToken);

    // Update session with new access token JTI
    await db.query(
      `UPDATE sessions
       SET access_token_jti = $1, last_activity = CURRENT_TIMESTAMP
       WHERE id = $2`,
      [accessPayload!.jti, session.id]
    );

    logger.info('Access token refreshed', { userId: session.user_id });

    return {
      accessToken,
      expiresIn: accessPayload!.exp - Math.floor(Date.now() / 1000),
    };
  }

  /**
   * Validate session
   */
  async validateSession(accessToken: string, deviceInfo?: DeviceInfo): Promise<boolean> {
    try {
      const payload = JWTUtils.verifyAccessToken(accessToken);

      // Check if session exists in Redis (fast path)
      const sessionKey = `session:${payload.sub}:*`;
      const keys = await redis.keys(sessionKey);

      if (keys.length === 0) {
        // Fallback to database
        const result = await db.query<Session>(
          `SELECT * FROM sessions
           WHERE user_id = $1 AND is_active = true AND expires_at > CURRENT_TIMESTAMP`,
          [payload.sub]
        );

        if (result.rows.length === 0) {
          return false;
        }
      }

      // IP binding check (if enabled and device info provided)
      if (deviceInfo && config.app.env === 'production') {
        const result = await db.query<Session>(
          `SELECT * FROM sessions
           WHERE user_id = $1 AND access_token_jti = $2 AND ip_address = $3
           AND is_active = true`,
          [payload.sub, payload.jti, deviceInfo.ip]
        );

        if (result.rows.length === 0) {
          logger.warn('IP mismatch detected', {
            userId: payload.sub,
            expectedIp: deviceInfo.ip,
          });
          return false;
        }
      }

      // Update last activity
      await this.updateSessionActivity(payload.sub, payload.jti);

      return true;
    } catch (error) {
      logger.error('Session validation failed', { error });
      return false;
    }
  }

  /**
   * Update session activity
   */
  private async updateSessionActivity(userId: string, jti: string): Promise<void> {
    await db.query(
      `UPDATE sessions
       SET last_activity = CURRENT_TIMESTAMP
       WHERE user_id = $1 AND access_token_jti = $2`,
      [userId, jti]
    );
  }

  /**
   * Revoke session
   */
  async revokeSession(sessionId: string, userId: string): Promise<void> {
    await db.query(
      `UPDATE sessions
       SET is_active = false
       WHERE id = $1 AND user_id = $2`,
      [sessionId, userId]
    );

    // Remove from Redis
    const sessionKey = `session:${userId}:*`;
    const keys = await redis.keys(sessionKey);
    for (const key of keys) {
      await redis.del(key);
    }

    logger.info('Session revoked', { sessionId, userId });
  }

  /**
   * Revoke all user sessions
   */
  async revokeAllUserSessions(userId: string): Promise<void> {
    await db.query(
      `UPDATE sessions
       SET is_active = false
       WHERE user_id = $1`,
      [userId]
    );

    // Remove all from Redis
    const sessionKey = `session:${userId}:*`;
    const keys = await redis.keys(sessionKey);
    for (const key of keys) {
      await redis.del(key);
    }

    logger.info('All sessions revoked', { userId });
  }

  /**
   * Get user sessions
   */
  async getUserSessions(userId: string): Promise<Session[]> {
    const result = await db.query<Session>(
      `SELECT * FROM sessions
       WHERE user_id = $1 AND is_active = true
       ORDER BY last_activity DESC`,
      [userId]
    );

    return result.rows;
  }

  /**
   * Clean up expired sessions
   */
  async cleanupExpiredSessions(): Promise<number> {
    const result = await db.query(
      `UPDATE sessions
       SET is_active = false
       WHERE expires_at < CURRENT_TIMESTAMP AND is_active = true`
    );

    logger.info('Expired sessions cleaned up', { count: result.rowCount });
    return result.rowCount || 0;
  }

  /**
   * Check for idle timeout
   */
  async checkIdleTimeout(userId: string, idleTimeoutMinutes: number = 30): Promise<void> {
    const idleThreshold = new Date(Date.now() - idleTimeoutMinutes * 60 * 1000);

    await db.query(
      `UPDATE sessions
       SET is_active = false
       WHERE user_id = $1 AND last_activity < $2 AND is_active = true`,
      [userId, idleThreshold]
    );
  }

  /**
   * Get session count for user
   */
  async getUserSessionCount(userId: string): Promise<number> {
    const result = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM sessions
       WHERE user_id = $1 AND is_active = true AND expires_at > CURRENT_TIMESTAMP`,
      [userId]
    );

    return parseInt(result.rows[0].count, 10);
  }
}

export const sessionService = new SessionService();
