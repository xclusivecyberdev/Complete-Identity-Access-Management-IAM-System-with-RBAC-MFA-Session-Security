import { redis } from '../config/redis';
import { config } from '../config';
import { logger } from '../utils/logger';

export class RateLimitService {
  /**
   * Check if rate limit is exceeded
   */
  async isRateLimited(identifier: string, action: string, maxAttempts?: number): Promise<boolean> {
    const key = `rate_limit:${action}:${identifier}`;
    const max = maxAttempts || config.security.rateLimitMax;

    try {
      const current = await redis.get(key);
      const count = current ? parseInt(current, 10) : 0;

      return count >= max;
    } catch (error) {
      logger.error('Rate limit check failed', { error, identifier, action });
      return false; // Fail open to not block legitimate users
    }
  }

  /**
   * Increment rate limit counter
   */
  async increment(identifier: string, action: string, windowSeconds?: number): Promise<number> {
    const key = `rate_limit:${action}:${identifier}`;
    const window = windowSeconds || Math.floor(config.security.rateLimitWindow / 1000);

    try {
      const count = await redis.incr(key);

      if (count === 1) {
        await redis.expire(key, window);
      }

      return count;
    } catch (error) {
      logger.error('Rate limit increment failed', { error, identifier, action });
      return 0;
    }
  }

  /**
   * Get remaining attempts
   */
  async getRemainingAttempts(
    identifier: string,
    action: string,
    maxAttempts?: number
  ): Promise<number> {
    const key = `rate_limit:${action}:${identifier}`;
    const max = maxAttempts || config.security.rateLimitMax;

    try {
      const current = await redis.get(key);
      const count = current ? parseInt(current, 10) : 0;
      return Math.max(0, max - count);
    } catch (error) {
      logger.error('Get remaining attempts failed', { error, identifier, action });
      return max;
    }
  }

  /**
   * Reset rate limit
   */
  async reset(identifier: string, action: string): Promise<void> {
    const key = `rate_limit:${action}:${identifier}`;

    try {
      await redis.del(key);
      logger.info('Rate limit reset', { identifier, action });
    } catch (error) {
      logger.error('Rate limit reset failed', { error, identifier, action });
    }
  }

  /**
   * Check login attempts and handle account lockout
   */
  async checkLoginAttempts(email: string): Promise<{
    allowed: boolean;
    remaining: number;
    lockedUntil?: Date;
  }> {
    const isLimited = await this.isRateLimited(email, 'login', config.security.maxLoginAttempts);

    if (isLimited) {
      const key = `rate_limit:login:${email}`;
      const ttl = await redis.ttl(key);
      const lockedUntil = new Date(Date.now() + ttl * 1000);

      return {
        allowed: false,
        remaining: 0,
        lockedUntil,
      };
    }

    const remaining = await this.getRemainingAttempts(
      email,
      'login',
      config.security.maxLoginAttempts
    );

    return {
      allowed: true,
      remaining,
    };
  }

  /**
   * Record failed login attempt
   */
  async recordFailedLogin(email: string): Promise<void> {
    const lockoutSeconds = Math.floor(config.security.lockoutDuration / 1000);
    await this.increment(email, 'login', lockoutSeconds);
  }

  /**
   * Record successful login (reset counter)
   */
  async recordSuccessfulLogin(email: string): Promise<void> {
    await this.reset(email, 'login');
  }
}

export const rateLimitService = new RateLimitService();
