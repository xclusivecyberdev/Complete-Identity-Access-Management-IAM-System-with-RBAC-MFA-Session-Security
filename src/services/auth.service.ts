import { db } from '../config/database';
import { User, RegisterDTO, LoginDTO, DeviceInfo } from '../types';
import { CryptoUtils } from '../utils/crypto';
import { emailService } from './email.service';
import { sessionService } from './session.service';
import { mfaService } from './mfa.service';
import { riskAssessmentService } from './riskAssessment.service';
import { rateLimitService } from './rateLimit.service';
import { auditService } from './audit.service';
import { logger } from '../utils/logger';

export class AuthService {
  /**
   * Register a new user
   */
  async register(data: RegisterDTO, deviceInfo: DeviceInfo): Promise<User> {
    // Check if user already exists
    const existingUser = await db.query(
      `SELECT id FROM users WHERE email = $1 OR username = $2`,
      [data.email, data.username]
    );

    if (existingUser.rows.length > 0) {
      throw new Error('User with this email or username already exists');
    }

    // Hash password
    const passwordHash = await CryptoUtils.hashPassword(data.password);

    // Generate email verification token
    const emailVerificationToken = CryptoUtils.generateToken();
    const emailVerificationExpires = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24 hours

    // Insert user
    const result = await db.query<User>(
      `INSERT INTO users
      (email, username, password_hash, first_name, last_name, phone_number,
       email_verification_token, email_verification_expires)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      RETURNING *`,
      [
        data.email,
        data.username,
        passwordHash,
        data.first_name || null,
        data.last_name || null,
        data.phone_number || null,
        emailVerificationToken,
        emailVerificationExpires,
      ]
    );

    const user = result.rows[0];

    // Assign default 'user' role
    await db.query(
      `INSERT INTO user_roles (user_id, role_id)
       SELECT $1, id FROM roles WHERE name = 'user'`,
      [user.id]
    );

    // Send verification email
    try {
      await emailService.sendVerificationEmail(user.email, emailVerificationToken);
    } catch (error) {
      logger.error('Failed to send verification email', { error, userId: user.id });
    }

    // Log audit event
    await auditService.log({
      user_id: user.id,
      action: 'user.register',
      resource_type: 'users',
      resource_id: user.id,
      ip_address: deviceInfo.ip,
      user_agent: deviceInfo.userAgent,
      status: 'success',
    });

    logger.info('User registered', { userId: user.id, email: user.email });

    return user;
  }

  /**
   * Login user
   */
  async login(
    data: LoginDTO,
    deviceInfo: DeviceInfo
  ): Promise<{
    requireMfa: boolean;
    mfaMethod?: string;
    accessToken?: string;
    refreshToken?: string;
    user?: Partial<User>;
  }> {
    // Check rate limiting
    const rateLimitCheck = await rateLimitService.checkLoginAttempts(data.email);
    if (!rateLimitCheck.allowed) {
      await auditService.log({
        action: 'user.login',
        details: { email: data.email, reason: 'rate_limited' },
        ip_address: deviceInfo.ip,
        user_agent: deviceInfo.userAgent,
        status: 'failure',
        error_message: 'Too many login attempts',
      });

      throw new Error(
        `Too many login attempts. Please try again after ${rateLimitCheck.lockedUntil?.toLocaleString()}`
      );
    }

    // Get user
    const result = await db.query<User>(
      `SELECT * FROM users WHERE email = $1 AND deleted_at IS NULL`,
      [data.email]
    );

    if (result.rows.length === 0) {
      await rateLimitService.recordFailedLogin(data.email);
      await this.recordLoginHistory(null, data.email, deviceInfo, false, 'invalid_credentials');

      throw new Error('Invalid email or password');
    }

    const user = result.rows[0];

    // Check if user is active
    if (!user.is_active) {
      await this.recordLoginHistory(user.id, data.email, deviceInfo, false, 'account_inactive');
      throw new Error('Account is inactive. Please contact support.');
    }

    // Check if user is locked
    if (user.is_locked || (user.locked_until && user.locked_until > new Date())) {
      await this.recordLoginHistory(user.id, data.email, deviceInfo, false, 'account_locked');
      throw new Error('Account is locked. Please try again later or contact support.');
    }

    // Verify password
    const isPasswordValid = await CryptoUtils.verifyPassword(data.password, user.password_hash);
    if (!isPasswordValid) {
      await rateLimitService.recordFailedLogin(data.email);
      await this.recordLoginHistory(user.id, data.email, deviceInfo, false, 'invalid_credentials');

      // Increment failed attempts
      await db.query(
        `UPDATE users
         SET failed_login_attempts = failed_login_attempts + 1,
             last_failed_login = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [user.id]
      );

      throw new Error('Invalid email or password');
    }

    // Reset failed login attempts
    await rateLimitService.recordSuccessfulLogin(data.email);
    await db.query(
      `UPDATE users
       SET failed_login_attempts = 0, last_failed_login = NULL
       WHERE id = $1`,
      [user.id]
    );

    // Get user roles and permissions
    const { roles, permissions } = await this.getUserRolesAndPermissions(user.id);

    // Assess risk
    const riskAssessment = await riskAssessmentService.assessLoginRisk(user.id, deviceInfo);

    // Check if MFA is required
    const hasMFA = await mfaService.hasMFAEnabled(user.id);
    const requireMfa = hasMFA || riskAssessment.requireMfa;

    if (requireMfa && !data.mfa_code) {
      // MFA required but not provided
      const primaryMethod = await mfaService.getPrimaryMFAMethod(user.id);

      // If SMS, send OTP
      if (primaryMethod?.method_type === 'sms') {
        await mfaService.sendSMSOTP(user.id);
      }

      await this.recordLoginHistory(
        user.id,
        data.email,
        deviceInfo,
        false,
        'mfa_required',
        riskAssessment.score
      );

      return {
        requireMfa: true,
        mfaMethod: primaryMethod?.method_type || 'totp',
      };
    }

    // Verify MFA if provided
    if (requireMfa && data.mfa_code) {
      const primaryMethod = await mfaService.getPrimaryMFAMethod(user.id);
      let mfaValid = false;

      if (primaryMethod?.method_type === 'totp') {
        mfaValid = await mfaService.verifyTOTP(user.id, data.mfa_code);
      } else if (primaryMethod?.method_type === 'sms') {
        mfaValid = await mfaService.verifySMSOTP(user.id, data.mfa_code);
      }

      // Try backup code if primary method fails
      if (!mfaValid) {
        mfaValid = await mfaService.verifyBackupCode(user.id, data.mfa_code);
      }

      if (!mfaValid) {
        await this.recordLoginHistory(
          user.id,
          data.email,
          deviceInfo,
          false,
          'invalid_mfa',
          riskAssessment.score
        );
        throw new Error('Invalid MFA code');
      }
    }

    // Create session
    const tokens = await sessionService.createSession(
      user.id,
      user.email,
      user.username,
      roles,
      permissions,
      deviceInfo
    );

    // Update last login
    await db.query(`UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = $1`, [user.id]);

    // Record successful login
    await this.recordLoginHistory(
      user.id,
      data.email,
      deviceInfo,
      true,
      undefined,
      riskAssessment.score,
      requireMfa
    );

    // Update device last seen or trust it
    if (riskAssessment.score < 30 && data.remember_me) {
      await riskAssessmentService.trustDevice(user.id, deviceInfo);
    } else {
      await riskAssessmentService.updateDeviceLastSeen(user.id, deviceInfo.fingerprint);
    }

    // Log audit event
    await auditService.log({
      user_id: user.id,
      action: 'user.login',
      ip_address: deviceInfo.ip,
      user_agent: deviceInfo.userAgent,
      status: 'success',
      details: { mfaUsed: requireMfa, riskScore: riskAssessment.score },
    });

    logger.info('User logged in', { userId: user.id, email: user.email });

    // Return sanitized user data
    const { password_hash, ...sanitizedUser } = user;

    return {
      requireMfa: false,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      user: sanitizedUser,
    };
  }

  /**
   * Logout user
   */
  async logout(userId: string, sessionId?: string): Promise<void> {
    if (sessionId) {
      await sessionService.revokeSession(sessionId, userId);
    } else {
      await sessionService.revokeAllUserSessions(userId);
    }

    await auditService.log({
      user_id: userId,
      action: 'user.logout',
      status: 'success',
    });

    logger.info('User logged out', { userId });
  }

  /**
   * Request password reset
   */
  async requestPasswordReset(email: string, deviceInfo: DeviceInfo): Promise<void> {
    const result = await db.query<User>(
      `SELECT * FROM users WHERE email = $1 AND deleted_at IS NULL`,
      [email]
    );

    // Don't reveal if email exists
    if (result.rows.length === 0) {
      logger.warn('Password reset requested for non-existent email', { email });
      return;
    }

    const user = result.rows[0];

    // Generate reset token
    const resetToken = CryptoUtils.generateToken();
    const resetExpires = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

    await db.query(
      `UPDATE users
       SET password_reset_token = $1, password_reset_expires = $2
       WHERE id = $3`,
      [resetToken, resetExpires, user.id]
    );

    // Send reset email
    await emailService.sendPasswordResetEmail(user.email, resetToken);

    // Log audit event
    await auditService.log({
      user_id: user.id,
      action: 'user.password_reset_request',
      ip_address: deviceInfo.ip,
      user_agent: deviceInfo.userAgent,
      status: 'success',
    });

    logger.info('Password reset requested', { userId: user.id });
  }

  /**
   * Reset password
   */
  async resetPassword(token: string, newPassword: string, deviceInfo: DeviceInfo): Promise<void> {
    const result = await db.query<User>(
      `SELECT * FROM users
       WHERE password_reset_token = $1
         AND password_reset_expires > CURRENT_TIMESTAMP
         AND deleted_at IS NULL`,
      [token]
    );

    if (result.rows.length === 0) {
      throw new Error('Invalid or expired reset token');
    }

    const user = result.rows[0];

    // Hash new password
    const passwordHash = await CryptoUtils.hashPassword(newPassword);

    // Update password and clear reset token
    await db.query(
      `UPDATE users
       SET password_hash = $1,
           password_reset_token = NULL,
           password_reset_expires = NULL,
           last_password_change = CURRENT_TIMESTAMP
       WHERE id = $2`,
      [passwordHash, user.id]
    );

    // Revoke all existing sessions
    await sessionService.revokeAllUserSessions(user.id);

    // Log audit event
    await auditService.log({
      user_id: user.id,
      action: 'user.password_reset',
      ip_address: deviceInfo.ip,
      user_agent: deviceInfo.userAgent,
      status: 'success',
    });

    // Send security alert
    await emailService.sendSecurityAlert(user.email, 'Password Changed', {
      Time: new Date().toLocaleString(),
      'IP Address': deviceInfo.ip,
      Location: `${deviceInfo.city}, ${deviceInfo.country}`,
    });

    logger.info('Password reset', { userId: user.id });
  }

  /**
   * Verify email
   */
  async verifyEmail(token: string): Promise<void> {
    const result = await db.query<User>(
      `SELECT * FROM users
       WHERE email_verification_token = $1
         AND email_verification_expires > CURRENT_TIMESTAMP
         AND deleted_at IS NULL`,
      [token]
    );

    if (result.rows.length === 0) {
      throw new Error('Invalid or expired verification token');
    }

    const user = result.rows[0];

    await db.query(
      `UPDATE users
       SET is_email_verified = true,
           email_verification_token = NULL,
           email_verification_expires = NULL
       WHERE id = $1`,
      [user.id]
    );

    await auditService.log({
      user_id: user.id,
      action: 'user.email_verified',
      status: 'success',
    });

    logger.info('Email verified', { userId: user.id });
  }

  /**
   * Get user roles and permissions
   */
  private async getUserRolesAndPermissions(
    userId: string
  ): Promise<{ roles: string[]; permissions: string[] }> {
    // Get roles
    const rolesResult = await db.query<{ name: string }>(
      `SELECT DISTINCT r.name
       FROM roles r
       INNER JOIN user_roles ur ON r.id = ur.role_id
       WHERE ur.user_id = $1 AND (ur.expires_at IS NULL OR ur.expires_at > CURRENT_TIMESTAMP)`,
      [userId]
    );

    const roles = rolesResult.rows.map((r) => r.name);

    // Get permissions
    const permissionsResult = await db.query<{ name: string }>(
      `SELECT DISTINCT p.name
       FROM permissions p
       INNER JOIN role_permissions rp ON p.id = rp.permission_id
       INNER JOIN user_roles ur ON rp.role_id = ur.role_id
       WHERE ur.user_id = $1 AND (ur.expires_at IS NULL OR ur.expires_at > CURRENT_TIMESTAMP)`,
      [userId]
    );

    const permissions = permissionsResult.rows.map((p) => p.name);

    return { roles, permissions };
  }

  /**
   * Record login history
   */
  private async recordLoginHistory(
    userId: string | null,
    email: string,
    deviceInfo: DeviceInfo,
    success: boolean,
    failureReason?: string,
    riskScore: number = 0,
    mfaUsed: boolean = false
  ): Promise<void> {
    await db.query(
      `INSERT INTO login_history
      (user_id, email, ip_address, user_agent, device_fingerprint, country, city,
       latitude, longitude, login_method, mfa_used, success, failure_reason, risk_score)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'password', $10, $11, $12, $13)`,
      [
        userId,
        email,
        deviceInfo.ip,
        deviceInfo.userAgent,
        deviceInfo.fingerprint,
        deviceInfo.country,
        deviceInfo.city,
        deviceInfo.latitude,
        deviceInfo.longitude,
        mfaUsed,
        success,
        failureReason,
        riskScore,
      ]
    );
  }
}

export const authService = new AuthService();
