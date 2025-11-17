import { db } from '../config/database';
import { config } from '../config';
import { DeviceInfo, RiskAssessment } from '../types';
import { DeviceInfoExtractor } from '../utils/deviceInfo';
import { logger } from '../utils/logger';

export class RiskAssessmentService {
  /**
   * Assess risk for a login attempt
   */
  async assessLoginRisk(userId: string, deviceInfo: DeviceInfo): Promise<RiskAssessment> {
    const factors = {
      newDevice: false,
      newLocation: false,
      impossibleTravel: false,
      suspiciousIp: false,
      unusualTime: false,
      velocityAnomaly: false,
    };

    let score = 0;

    // Check for new device
    const isNewDevice = await this.isNewDevice(userId, deviceInfo.fingerprint);
    if (isNewDevice) {
      factors.newDevice = true;
      score += 25;
    }

    // Check for new location
    if (deviceInfo.country && deviceInfo.latitude && deviceInfo.longitude) {
      const isNewLocation = await this.isNewLocation(
        userId,
        deviceInfo.country,
        deviceInfo.latitude,
        deviceInfo.longitude
      );
      if (isNewLocation) {
        factors.newLocation = true;
        score += 20;
      }

      // Check for impossible travel
      const impossibleTravel = await this.detectImpossibleTravel(
        userId,
        deviceInfo.latitude,
        deviceInfo.longitude
      );
      if (impossibleTravel) {
        factors.impossibleTravel = true;
        score += 40;
      }
    }

    // Check for suspicious IP
    // In production, integrate with IP reputation services
    const isSuspicious = await this.isSuspiciousIp(deviceInfo.ip);
    if (isSuspicious) {
      factors.suspiciousIp = true;
      score += 30;
    }

    // Check for unusual time
    const isUnusualTime = this.isUnusualLoginTime(userId);
    if (isUnusualTime) {
      factors.unusualTime = true;
      score += 15;
    }

    // Check for velocity anomaly (multiple rapid login attempts)
    const hasVelocityAnomaly = await this.detectVelocityAnomaly(userId);
    if (hasVelocityAnomaly) {
      factors.velocityAnomaly = true;
      score += 25;
    }

    const requireMfa = score >= config.adaptiveAuth.riskScoreThreshold;

    logger.info('Risk assessment completed', {
      userId,
      score,
      factors,
      requireMfa,
    });

    return {
      score,
      factors,
      requireMfa,
    };
  }

  /**
   * Check if device is new for user
   */
  private async isNewDevice(userId: string, fingerprint: string): Promise<boolean> {
    const result = await db.query(
      `SELECT id FROM trusted_devices
       WHERE user_id = $1 AND device_fingerprint = $2`,
      [userId, fingerprint]
    );

    return result.rows.length === 0;
  }

  /**
   * Check if location is new for user
   */
  private async isNewLocation(
    userId: string,
    country: string,
    latitude: number,
    longitude: number
  ): Promise<boolean> {
    const result = await db.query(
      `SELECT country FROM login_history
       WHERE user_id = $1 AND success = true AND country = $2
       LIMIT 1`,
      [userId, country]
    );

    return result.rows.length === 0;
  }

  /**
   * Detect impossible travel
   */
  private async detectImpossibleTravel(
    userId: string,
    currentLat: number,
    currentLon: number
  ): Promise<boolean> {
    // Get last successful login location and time
    const result = await db.query(
      `SELECT latitude, longitude, created_at
       FROM login_history
       WHERE user_id = $1 AND success = true
         AND latitude IS NOT NULL AND longitude IS NOT NULL
       ORDER BY created_at DESC
       LIMIT 1`,
      [userId]
    );

    if (result.rows.length === 0) {
      return false;
    }

    const lastLogin = result.rows[0];
    const timeDiff = (Date.now() - new Date(lastLogin.created_at).getTime()) / 1000 / 3600; // hours

    if (timeDiff > 24) {
      return false; // More than 24 hours, travel is reasonable
    }

    const distance = DeviceInfoExtractor.calculateDistance(
      lastLogin.latitude,
      lastLogin.longitude,
      currentLat,
      currentLon
    );

    const speedKmh = distance / timeDiff;
    const isImpossible = speedKmh > config.adaptiveAuth.impossibleTravelSpeedKmh;

    if (isImpossible) {
      logger.warn('Impossible travel detected', {
        userId,
        distance,
        timeDiff,
        speedKmh,
      });
    }

    return isImpossible;
  }

  /**
   * Check if IP is suspicious
   */
  private async isSuspiciousIp(ip: string): Promise<boolean> {
    // In production, integrate with:
    // - AbuseIPDB
    // - IPQualityScore
    // - MaxMind minFraud
    // For now, check against a basic list or patterns

    // Check if IP is in a suspicious range or known bad IP list
    // This is a placeholder - implement actual IP reputation checking
    const suspiciousPatterns = [
      /^10\./, // Private networks shouldn't reach external services
      /^192\.168\./, // Private networks
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./, // Private networks
    ];

    return suspiciousPatterns.some((pattern) => pattern.test(ip));
  }

  /**
   * Check if login time is unusual
   */
  private isUnusualLoginTime(userId: string): boolean {
    const hour = new Date().getHours();

    // Consider 2 AM - 6 AM as unusual login times
    // In production, learn user's typical login patterns
    return hour >= 2 && hour < 6;
  }

  /**
   * Detect velocity anomaly (multiple rapid attempts)
   */
  private async detectVelocityAnomaly(userId: string): Promise<boolean> {
    const fiveMinutesAgo = new Date(Date.now() - 5 * 60 * 1000);

    const result = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count
       FROM login_history
       WHERE user_id = $1 AND created_at >= $2`,
      [userId, fiveMinutesAgo]
    );

    const attemptCount = parseInt(result.rows[0]?.count || '0', 10);
    return attemptCount > 5; // More than 5 attempts in 5 minutes
  }

  /**
   * Record device as trusted
   */
  async trustDevice(userId: string, deviceInfo: DeviceInfo, trustDays: number = 30): Promise<void> {
    const trustExpires = new Date();
    trustExpires.setDate(trustExpires.getDate() + trustDays);

    await db.query(
      `INSERT INTO trusted_devices
      (user_id, device_fingerprint, device_name, user_agent, ip_address, country, city, is_trusted, trust_expires)
      VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8)
      ON CONFLICT (user_id, device_fingerprint)
      DO UPDATE SET
        last_seen = CURRENT_TIMESTAMP,
        is_trusted = true,
        trust_expires = $8`,
      [
        userId,
        deviceInfo.fingerprint,
        deviceInfo.name,
        deviceInfo.userAgent,
        deviceInfo.ip,
        deviceInfo.country,
        deviceInfo.city,
        trustExpires,
      ]
    );

    logger.info('Device trusted', { userId, fingerprint: deviceInfo.fingerprint });
  }

  /**
   * Update device last seen
   */
  async updateDeviceLastSeen(userId: string, fingerprint: string): Promise<void> {
    await db.query(
      `UPDATE trusted_devices
       SET last_seen = CURRENT_TIMESTAMP
       WHERE user_id = $1 AND device_fingerprint = $2`,
      [userId, fingerprint]
    );
  }
}

export const riskAssessmentService = new RiskAssessmentService();
