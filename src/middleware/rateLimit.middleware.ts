import { Request, Response, NextFunction } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitService } from '../services/rateLimit.service';
import { config } from '../config';

/**
 * General API rate limiter
 */
export const apiRateLimiter = rateLimit({
  windowMs: config.security.rateLimitWindow,
  max: config.security.rateLimitMax,
  message: 'Too many requests from this IP, please try again later',
  standardHeaders: true,
  legacyHeaders: false,
});

/**
 * Strict rate limiter for authentication endpoints
 */
export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 requests per window
  message: 'Too many login attempts, please try again later',
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
});

/**
 * Rate limiter for password reset
 */
export const passwordResetRateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 3, // 3 requests per hour
  message: 'Too many password reset requests, please try again later',
  standardHeaders: true,
  legacyHeaders: false,
});

/**
 * Custom rate limiter using Redis
 */
export const customRateLimiter = (action: string, maxAttempts: number, windowSeconds: number) => {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const identifier = req.ip || 'unknown';
      const isLimited = await rateLimitService.isRateLimited(identifier, action, maxAttempts);

      if (isLimited) {
        res.status(429).json({
          error: 'Rate limit exceeded',
          retryAfter: windowSeconds,
        });
        return;
      }

      await rateLimitService.increment(identifier, action, windowSeconds);
      next();
    } catch (error) {
      // Fail open to not block users on rate limit errors
      next();
    }
  };
};
