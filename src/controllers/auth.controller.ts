import { Request, Response } from 'express';
import { authService } from '../services/auth.service';
import { sessionService } from '../services/session.service';
import { DeviceInfoExtractor } from '../utils/deviceInfo';
import { Validators } from '../utils/validators';
import { logger } from '../utils/logger';

export class AuthController {
  /**
   * Register new user
   */
  async register(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.registerSchema, req.body);
      const deviceInfo = DeviceInfoExtractor.extract(req);

      const user = await authService.register(data, deviceInfo);

      const { password_hash, ...sanitizedUser } = user;

      res.status(201).json({
        message: 'User registered successfully. Please verify your email.',
        user: sanitizedUser,
      });
    } catch (error: any) {
      logger.error('Registration error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  /**
   * Login user
   */
  async login(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.loginSchema, req.body);
      const deviceInfo = DeviceInfoExtractor.extract(req);

      const result = await authService.login(data, deviceInfo);

      if (result.requireMfa) {
        res.status(200).json({
          requireMfa: true,
          mfaMethod: result.mfaMethod,
          message: 'MFA verification required',
        });
        return;
      }

      res.status(200).json({
        message: 'Login successful',
        accessToken: result.accessToken,
        refreshToken: result.refreshToken,
        user: result.user,
      });
    } catch (error: any) {
      logger.error('Login error', { error: error.message });
      res.status(401).json({ error: error.message });
    }
  }

  /**
   * Refresh access token
   */
  async refreshToken(req: Request, res: Response): Promise<void> {
    try {
      const { refreshToken } = req.body;

      if (!refreshToken) {
        res.status(400).json({ error: 'Refresh token required' });
        return;
      }

      const tokens = await sessionService.refreshAccessToken(refreshToken);

      res.status(200).json({
        accessToken: tokens.accessToken,
        expiresIn: tokens.expiresIn,
      });
    } catch (error: any) {
      logger.error('Token refresh error', { error: error.message });
      res.status(401).json({ error: error.message });
    }
  }

  /**
   * Logout user
   */
  async logout(req: Request, res: Response): Promise<void> {
    try {
      const userId = req.user!.id;
      const sessionId = req.body.sessionId;

      await authService.logout(userId, sessionId);

      res.status(200).json({ message: 'Logged out successfully' });
    } catch (error: any) {
      logger.error('Logout error', { error: error.message });
      res.status(500).json({ error: error.message });
    }
  }

  /**
   * Request password reset
   */
  async requestPasswordReset(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.passwordResetRequestSchema, req.body);
      const deviceInfo = DeviceInfoExtractor.extract(req);

      await authService.requestPasswordReset(data.email, deviceInfo);

      res.status(200).json({
        message: 'If the email exists, a password reset link has been sent',
      });
    } catch (error: any) {
      logger.error('Password reset request error', { error: error.message });
      res.status(500).json({ error: error.message });
    }
  }

  /**
   * Reset password
   */
  async resetPassword(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.passwordResetSchema, req.body);
      const deviceInfo = DeviceInfoExtractor.extract(req);

      await authService.resetPassword(data.token, data.new_password, deviceInfo);

      res.status(200).json({ message: 'Password reset successfully' });
    } catch (error: any) {
      logger.error('Password reset error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  /**
   * Verify email
   */
  async verifyEmail(req: Request, res: Response): Promise<void> {
    try {
      const { token } = req.query;

      if (!token || typeof token !== 'string') {
        res.status(400).json({ error: 'Verification token required' });
        return;
      }

      await authService.verifyEmail(token);

      res.status(200).json({ message: 'Email verified successfully' });
    } catch (error: any) {
      logger.error('Email verification error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  /**
   * Get current user
   */
  async getCurrentUser(req: Request, res: Response): Promise<void> {
    try {
      res.status(200).json({ user: req.user });
    } catch (error: any) {
      logger.error('Get current user error', { error: error.message });
      res.status(500).json({ error: error.message });
    }
  }
}

export const authController = new AuthController();
