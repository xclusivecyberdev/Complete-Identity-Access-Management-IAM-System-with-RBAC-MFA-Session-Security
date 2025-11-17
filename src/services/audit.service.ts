import { db } from '../config/database';
import { AuditLog, SecurityEvent } from '../types';
import { logger } from '../utils/logger';

export class AuditService {
  /**
   * Log an audit event
   */
  async log(data: {
    user_id?: string;
    action: string;
    resource_type?: string;
    resource_id?: string;
    details?: Record<string, any>;
    ip_address?: string;
    user_agent?: string;
    status: 'success' | 'failure' | 'error';
    error_message?: string;
  }): Promise<void> {
    try {
      await db.query(
        `INSERT INTO audit_logs
        (user_id, action, resource_type, resource_id, details, ip_address, user_agent, status, error_message)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          data.user_id || null,
          data.action,
          data.resource_type || null,
          data.resource_id || null,
          data.details ? JSON.stringify(data.details) : null,
          data.ip_address || null,
          data.user_agent || null,
          data.status,
          data.error_message || null,
        ]
      );

      logger.info('Audit log created', {
        action: data.action,
        user_id: data.user_id,
        status: data.status,
      });
    } catch (error) {
      logger.error('Failed to create audit log', { error, data });
    }
  }

  /**
   * Get audit logs with pagination and filtering
   */
  async getLogs(filters: {
    user_id?: string;
    action?: string;
    resource_type?: string;
    status?: string;
    start_date?: Date;
    end_date?: Date;
    limit?: number;
    offset?: number;
  }): Promise<{ logs: AuditLog[]; total: number }> {
    const conditions: string[] = [];
    const params: any[] = [];
    let paramCount = 1;

    if (filters.user_id) {
      conditions.push(`user_id = $${paramCount++}`);
      params.push(filters.user_id);
    }

    if (filters.action) {
      conditions.push(`action = $${paramCount++}`);
      params.push(filters.action);
    }

    if (filters.resource_type) {
      conditions.push(`resource_type = $${paramCount++}`);
      params.push(filters.resource_type);
    }

    if (filters.status) {
      conditions.push(`status = $${paramCount++}`);
      params.push(filters.status);
    }

    if (filters.start_date) {
      conditions.push(`created_at >= $${paramCount++}`);
      params.push(filters.start_date);
    }

    if (filters.end_date) {
      conditions.push(`created_at <= $${paramCount++}`);
      params.push(filters.end_date);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

    // Get total count
    const countResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM audit_logs ${whereClause}`,
      params
    );
    const total = parseInt(countResult.rows[0].count, 10);

    // Get paginated results
    const limit = filters.limit || 50;
    const offset = filters.offset || 0;
    params.push(limit, offset);

    const result = await db.query<AuditLog>(
      `SELECT * FROM audit_logs ${whereClause}
       ORDER BY created_at DESC
       LIMIT $${paramCount++} OFFSET $${paramCount}`,
      params
    );

    return {
      logs: result.rows,
      total,
    };
  }

  /**
   * Create a security event
   */
  async createSecurityEvent(data: {
    user_id?: string;
    event_type: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    description?: string;
    metadata?: Record<string, any>;
    ip_address?: string;
  }): Promise<void> {
    try {
      await db.query(
        `INSERT INTO security_events
        (user_id, event_type, severity, description, metadata, ip_address)
        VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          data.user_id || null,
          data.event_type,
          data.severity,
          data.description || null,
          data.metadata ? JSON.stringify(data.metadata) : null,
          data.ip_address || null,
        ]
      );

      logger.warn('Security event created', {
        event_type: data.event_type,
        severity: data.severity,
        user_id: data.user_id,
      });
    } catch (error) {
      logger.error('Failed to create security event', { error, data });
    }
  }

  /**
   * Get security events
   */
  async getSecurityEvents(filters: {
    user_id?: string;
    event_type?: string;
    severity?: string;
    resolved?: boolean;
    start_date?: Date;
    end_date?: Date;
    limit?: number;
    offset?: number;
  }): Promise<{ events: SecurityEvent[]; total: number }> {
    const conditions: string[] = [];
    const params: any[] = [];
    let paramCount = 1;

    if (filters.user_id) {
      conditions.push(`user_id = $${paramCount++}`);
      params.push(filters.user_id);
    }

    if (filters.event_type) {
      conditions.push(`event_type = $${paramCount++}`);
      params.push(filters.event_type);
    }

    if (filters.severity) {
      conditions.push(`severity = $${paramCount++}`);
      params.push(filters.severity);
    }

    if (filters.resolved !== undefined) {
      conditions.push(`resolved = $${paramCount++}`);
      params.push(filters.resolved);
    }

    if (filters.start_date) {
      conditions.push(`created_at >= $${paramCount++}`);
      params.push(filters.start_date);
    }

    if (filters.end_date) {
      conditions.push(`created_at <= $${paramCount++}`);
      params.push(filters.end_date);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

    // Get total count
    const countResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM security_events ${whereClause}`,
      params
    );
    const total = parseInt(countResult.rows[0].count, 10);

    // Get paginated results
    const limit = filters.limit || 50;
    const offset = filters.offset || 0;
    params.push(limit, offset);

    const result = await db.query<SecurityEvent>(
      `SELECT * FROM security_events ${whereClause}
       ORDER BY created_at DESC
       LIMIT $${paramCount++} OFFSET $${paramCount}`,
      params
    );

    return {
      events: result.rows,
      total,
    };
  }

  /**
   * Resolve a security event
   */
  async resolveSecurityEvent(eventId: string, resolvedBy: string): Promise<void> {
    await db.query(
      `UPDATE security_events
       SET resolved = true, resolved_at = CURRENT_TIMESTAMP, resolved_by = $1
       WHERE id = $2`,
      [resolvedBy, eventId]
    );

    logger.info('Security event resolved', { eventId, resolvedBy });
  }

  /**
   * Get security dashboard metrics
   */
  async getDashboardMetrics(days: number = 7): Promise<{
    totalLogins: number;
    failedLogins: number;
    mfaUsage: number;
    securityEvents: { severity: string; count: number }[];
    topEvents: { event_type: string; count: number }[];
  }> {
    const startDate = new Date();
    startDate.setDate(startDate.getDate() - days);

    // Total logins
    const totalLoginsResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM login_history
       WHERE success = true AND created_at >= $1`,
      [startDate]
    );

    // Failed logins
    const failedLoginsResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM login_history
       WHERE success = false AND created_at >= $1`,
      [startDate]
    );

    // MFA usage
    const mfaUsageResult = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM login_history
       WHERE mfa_used = true AND created_at >= $1`,
      [startDate]
    );

    // Security events by severity
    const securityEventsResult = await db.query<{ severity: string; count: string }>(
      `SELECT severity, COUNT(*) as count FROM security_events
       WHERE created_at >= $1
       GROUP BY severity`,
      [startDate]
    );

    // Top event types
    const topEventsResult = await db.query<{ event_type: string; count: string }>(
      `SELECT event_type, COUNT(*) as count FROM security_events
       WHERE created_at >= $1
       GROUP BY event_type
       ORDER BY count DESC
       LIMIT 10`,
      [startDate]
    );

    return {
      totalLogins: parseInt(totalLoginsResult.rows[0]?.count || '0', 10),
      failedLogins: parseInt(failedLoginsResult.rows[0]?.count || '0', 10),
      mfaUsage: parseInt(mfaUsageResult.rows[0]?.count || '0', 10),
      securityEvents: securityEventsResult.rows.map((row) => ({
        severity: row.severity,
        count: parseInt(row.count, 10),
      })),
      topEvents: topEventsResult.rows.map((row) => ({
        event_type: row.event_type,
        count: parseInt(row.count, 10),
      })),
    };
  }
}

export const auditService = new AuditService();
