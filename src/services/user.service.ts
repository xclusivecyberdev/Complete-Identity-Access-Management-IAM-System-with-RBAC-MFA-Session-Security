import { db } from '../config/database';
import { User, UpdateProfileDTO, LoginHistory } from '../types';
import { CryptoUtils } from '../utils/crypto';
import { sessionService } from './session.service';
import { auditService } from './audit.service';
import { logger } from '../utils/logger';

export class UserService {
  /**
   * Get user by ID
   */
  async getUserById(userId: string): Promise<User | null> {
    const result = await db.query<User>(
      `SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL`,
      [userId]
    );
    return result.rows[0] || null;
  }

  /**
   * Get user by email
   */
  async getUserByEmail(email: string): Promise<User | null> {
    const result = await db.query<User>(
      `SELECT * FROM users WHERE email = $1 AND deleted_at IS NULL`,
      [email]
    );
    return result.rows[0] || null;
  }

  /**
   * Update user profile
   */
  async updateProfile(userId: string, data: UpdateProfileDTO): Promise<User> {
    const setClauses: string[] = [];
    const values: any[] = [];
    let paramCount = 1;

    if (data.first_name !== undefined) {
      setClauses.push(`first_name = $${paramCount++}`);
      values.push(data.first_name);
    }

    if (data.last_name !== undefined) {
      setClauses.push(`last_name = $${paramCount++}`);
      values.push(data.last_name);
    }

    if (data.phone_number !== undefined) {
      setClauses.push(`phone_number = $${paramCount++}`);
      values.push(data.phone_number);
    }

    values.push(userId);

    const result = await db.query<User>(
      `UPDATE users
       SET ${setClauses.join(', ')}, updated_at = CURRENT_TIMESTAMP
       WHERE id = $${paramCount}
       RETURNING *`,
      values
    );

    await auditService.log({
      user_id: userId,
      action: 'user.update_profile',
      resource_type: 'users',
      resource_id: userId,
      status: 'success',
    });

    logger.info('User profile updated', { userId });
    return result.rows[0];
  }

  /**
   * Change password
   */
  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string
  ): Promise<void> {
    const user = await this.getUserById(userId);
    if (!user) {
      throw new Error('User not found');
    }

    // Verify current password
    const isValid = await CryptoUtils.verifyPassword(currentPassword, user.password_hash);
    if (!isValid) {
      throw new Error('Current password is incorrect');
    }

    // Hash new password
    const newPasswordHash = await CryptoUtils.hashPassword(newPassword);

    // Update password
    await db.query(
      `UPDATE users
       SET password_hash = $1, last_password_change = CURRENT_TIMESTAMP
       WHERE id = $2`,
      [newPasswordHash, userId]
    );

    // Revoke all existing sessions except current one
    await sessionService.revokeAllUserSessions(userId);

    await auditService.log({
      user_id: userId,
      action: 'user.change_password',
      resource_type: 'users',
      resource_id: userId,
      status: 'success',
    });

    logger.info('User password changed', { userId });
  }

  /**
   * Get user login history
   */
  async getLoginHistory(userId: string, limit: number = 50): Promise<LoginHistory[]> {
    const result = await db.query<LoginHistory>(
      `SELECT * FROM login_history
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT $2`,
      [userId, limit]
    );
    return result.rows;
  }

  /**
   * Get all users (admin)
   */
  async getAllUsers(filters: {
    is_active?: boolean;
    is_email_verified?: boolean;
    search?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ users: User[]; total: number }> {
    const conditions: string[] = ['deleted_at IS NULL'];
    const params: any[] = [];
    let paramCount = 1;

    if (filters.is_active !== undefined) {
      conditions.push(`is_active = $${paramCount++}`);
      params.push(filters.is_active);
    }

    if (filters.is_email_verified !== undefined) {
      conditions.push(`is_email_verified = $${paramCount++}`);
      params.push(filters.is_email_verified);
    }

    if (filters.search) {
      conditions.push(
        `(email ILIKE $${paramCount} OR username ILIKE $${paramCount} OR first_name ILIKE $${paramCount} OR last_name ILIKE $${paramCount})`
      );
      params.push(`%${filters.search}%`);
      paramCount++;
    }

    const whereClause = `WHERE ${conditions.join(' AND ')}`;

    // Get total count
    const countResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM users ${whereClause}`,
      params
    );
    const total = parseInt(countResult.rows[0].count, 10);

    // Get paginated results
    const limit = filters.limit || 50;
    const offset = filters.offset || 0;
    params.push(limit, offset);

    const result = await db.query<User>(
      `SELECT * FROM users ${whereClause}
       ORDER BY created_at DESC
       LIMIT $${paramCount++} OFFSET $${paramCount}`,
      params
    );

    return {
      users: result.rows,
      total,
    };
  }

  /**
   * Activate user (admin)
   */
  async activateUser(userId: string, activatedBy: string): Promise<void> {
    await db.query(`UPDATE users SET is_active = true WHERE id = $1`, [userId]);

    await auditService.log({
      user_id: activatedBy,
      action: 'user.activate',
      resource_type: 'users',
      resource_id: userId,
      status: 'success',
    });

    logger.info('User activated', { userId, activatedBy });
  }

  /**
   * Deactivate user (admin)
   */
  async deactivateUser(userId: string, deactivatedBy: string): Promise<void> {
    await db.query(`UPDATE users SET is_active = false WHERE id = $1`, [userId]);

    // Revoke all sessions
    await sessionService.revokeAllUserSessions(userId);

    await auditService.log({
      user_id: deactivatedBy,
      action: 'user.deactivate',
      resource_type: 'users',
      resource_id: userId,
      status: 'success',
    });

    await auditService.createSecurityEvent({
      user_id: userId,
      event_type: 'account_deactivated',
      severity: 'medium',
      description: `Account deactivated by admin ${deactivatedBy}`,
    });

    logger.info('User deactivated', { userId, deactivatedBy });
  }

  /**
   * Lock user account (admin)
   */
  async lockUser(userId: string, lockedBy: string, durationMinutes: number = 30): Promise<void> {
    const lockedUntil = new Date(Date.now() + durationMinutes * 60 * 1000);

    await db.query(
      `UPDATE users SET is_locked = true, locked_until = $1 WHERE id = $2`,
      [lockedUntil, userId]
    );

    // Revoke all sessions
    await sessionService.revokeAllUserSessions(userId);

    await auditService.log({
      user_id: lockedBy,
      action: 'user.lock',
      resource_type: 'users',
      resource_id: userId,
      details: { lockedUntil, durationMinutes },
      status: 'success',
    });

    await auditService.createSecurityEvent({
      user_id: userId,
      event_type: 'account_locked',
      severity: 'high',
      description: `Account locked by admin ${lockedBy} until ${lockedUntil.toLocaleString()}`,
    });

    logger.info('User locked', { userId, lockedBy, lockedUntil });
  }

  /**
   * Unlock user account (admin)
   */
  async unlockUser(userId: string, unlockedBy: string): Promise<void> {
    await db.query(
      `UPDATE users SET is_locked = false, locked_until = NULL, failed_login_attempts = 0 WHERE id = $1`,
      [userId]
    );

    await auditService.log({
      user_id: unlockedBy,
      action: 'user.unlock',
      resource_type: 'users',
      resource_id: userId,
      status: 'success',
    });

    logger.info('User unlocked', { userId, unlockedBy });
  }

  /**
   * Delete user (soft delete)
   */
  async deleteUser(userId: string, deletedBy: string): Promise<void> {
    await db.query(
      `UPDATE users SET deleted_at = CURRENT_TIMESTAMP WHERE id = $1`,
      [userId]
    );

    // Revoke all sessions
    await sessionService.revokeAllUserSessions(userId);

    await auditService.log({
      user_id: deletedBy,
      action: 'user.delete',
      resource_type: 'users',
      resource_id: userId,
      status: 'success',
    });

    logger.info('User deleted', { userId, deletedBy });
  }

  /**
   * Get user statistics
   */
  async getUserStatistics(userId: string): Promise<{
    totalLogins: number;
    failedLogins: number;
    lastLogin?: Date;
    activeSessions: number;
    mfaEnabled: boolean;
  }> {
    // Total logins
    const totalLoginsResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM login_history WHERE user_id = $1 AND success = true`,
      [userId]
    );

    // Failed logins
    const failedLoginsResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM login_history WHERE user_id = $1 AND success = false`,
      [userId]
    );

    // Last login
    const lastLoginResult = await db.query<{ last_login: Date }>(
      `SELECT last_login FROM users WHERE id = $1`,
      [userId]
    );

    // Active sessions
    const activeSessionsCount = await sessionService.getUserSessionCount(userId);

    // MFA enabled
    const mfaResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM mfa_methods WHERE user_id = $1 AND is_enabled = true`,
      [userId]
    );

    return {
      totalLogins: parseInt(totalLoginsResult.rows[0]?.count || '0', 10),
      failedLogins: parseInt(failedLoginsResult.rows[0]?.count || '0', 10),
      lastLogin: lastLoginResult.rows[0]?.last_login,
      activeSessions: activeSessionsCount,
      mfaEnabled: parseInt(mfaResult.rows[0]?.count || '0', 10) > 0,
    };
  }
}

export const userService = new UserService();
