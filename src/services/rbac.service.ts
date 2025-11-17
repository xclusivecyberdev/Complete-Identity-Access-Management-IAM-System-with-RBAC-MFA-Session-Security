import { db } from '../config/database';
import { Role, Permission, Group } from '../types';
import { auditService } from './audit.service';
import { logger } from '../utils/logger';

export class RBACService {
  /**
   * Create a new role
   */
  async createRole(
    name: string,
    description: string | undefined,
    permissionIds: string[],
    createdBy: string
  ): Promise<Role> {
    return await db.transaction(async (client) => {
      // Create role
      const result = await client.query<Role>(
        `INSERT INTO roles (name, description, is_system_role)
         VALUES ($1, $2, false)
         RETURNING *`,
        [name, description || null]
      );

      const role = result.rows[0];

      // Assign permissions
      if (permissionIds.length > 0) {
        const values = permissionIds.map((permId, idx) => `($1, $${idx + 2})`).join(',');
        const params = [role.id, ...permissionIds];

        await client.query(
          `INSERT INTO role_permissions (role_id, permission_id)
           VALUES ${values}`,
          params
        );
      }

      await auditService.log({
        user_id: createdBy,
        action: 'role.create',
        resource_type: 'roles',
        resource_id: role.id,
        details: { name, permissionCount: permissionIds.length },
        status: 'success',
      });

      logger.info('Role created', { roleId: role.id, name });
      return role;
    });
  }

  /**
   * Update role
   */
  async updateRole(
    roleId: string,
    name: string,
    description: string | undefined,
    permissionIds: string[],
    updatedBy: string
  ): Promise<Role> {
    return await db.transaction(async (client) => {
      // Check if it's a system role
      const checkResult = await client.query<{ is_system_role: boolean }>(
        `SELECT is_system_role FROM roles WHERE id = $1`,
        [roleId]
      );

      if (checkResult.rows[0]?.is_system_role) {
        throw new Error('Cannot modify system roles');
      }

      // Update role
      const result = await client.query<Role>(
        `UPDATE roles
         SET name = $1, description = $2, updated_at = CURRENT_TIMESTAMP
         WHERE id = $3
         RETURNING *`,
        [name, description || null, roleId]
      );

      if (result.rows.length === 0) {
        throw new Error('Role not found');
      }

      const role = result.rows[0];

      // Remove existing permissions
      await client.query(`DELETE FROM role_permissions WHERE role_id = $1`, [roleId]);

      // Assign new permissions
      if (permissionIds.length > 0) {
        const values = permissionIds.map((permId, idx) => `($1, $${idx + 2})`).join(',');
        const params = [roleId, ...permissionIds];

        await client.query(
          `INSERT INTO role_permissions (role_id, permission_id)
           VALUES ${values}`,
          params
        );
      }

      await auditService.log({
        user_id: updatedBy,
        action: 'role.update',
        resource_type: 'roles',
        resource_id: roleId,
        details: { name, permissionCount: permissionIds.length },
        status: 'success',
      });

      logger.info('Role updated', { roleId, name });
      return role;
    });
  }

  /**
   * Delete role
   */
  async deleteRole(roleId: string, deletedBy: string): Promise<void> {
    // Check if it's a system role
    const checkResult = await db.query<{ is_system_role: boolean; name: string }>(
      `SELECT is_system_role, name FROM roles WHERE id = $1`,
      [roleId]
    );

    if (checkResult.rows[0]?.is_system_role) {
      throw new Error('Cannot delete system roles');
    }

    const roleName = checkResult.rows[0]?.name;

    await db.query(`DELETE FROM roles WHERE id = $1`, [roleId]);

    await auditService.log({
      user_id: deletedBy,
      action: 'role.delete',
      resource_type: 'roles',
      resource_id: roleId,
      details: { name: roleName },
      status: 'success',
    });

    logger.info('Role deleted', { roleId, name: roleName });
  }

  /**
   * Get all roles
   */
  async getRoles(): Promise<Role[]> {
    const result = await db.query<Role>(
      `SELECT * FROM roles ORDER BY is_system_role DESC, name ASC`
    );
    return result.rows;
  }

  /**
   * Get role by ID
   */
  async getRoleById(roleId: string): Promise<Role | null> {
    const result = await db.query<Role>(`SELECT * FROM roles WHERE id = $1`, [roleId]);
    return result.rows[0] || null;
  }

  /**
   * Get role permissions
   */
  async getRolePermissions(roleId: string): Promise<Permission[]> {
    const result = await db.query<Permission>(
      `SELECT p.* FROM permissions p
       INNER JOIN role_permissions rp ON p.id = rp.permission_id
       WHERE rp.role_id = $1
       ORDER BY p.resource, p.action`,
      [roleId]
    );
    return result.rows;
  }

  /**
   * Assign role to user
   */
  async assignRoleToUser(
    userId: string,
    roleId: string,
    assignedBy: string,
    expiresAt?: Date
  ): Promise<void> {
    await db.query(
      `INSERT INTO user_roles (user_id, role_id, assigned_by, expires_at)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (user_id, role_id) DO UPDATE SET
         assigned_by = $3, assigned_at = CURRENT_TIMESTAMP, expires_at = $4`,
      [userId, roleId, assignedBy, expiresAt || null]
    );

    await auditService.log({
      user_id: assignedBy,
      action: 'role.assign',
      resource_type: 'users',
      resource_id: userId,
      details: { roleId, expiresAt },
      status: 'success',
    });

    logger.info('Role assigned to user', { userId, roleId });
  }

  /**
   * Remove role from user
   */
  async removeRoleFromUser(userId: string, roleId: string, removedBy: string): Promise<void> {
    await db.query(
      `DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`,
      [userId, roleId]
    );

    await auditService.log({
      user_id: removedBy,
      action: 'role.remove',
      resource_type: 'users',
      resource_id: userId,
      details: { roleId },
      status: 'success',
    });

    logger.info('Role removed from user', { userId, roleId });
  }

  /**
   * Get user roles
   */
  async getUserRoles(userId: string): Promise<Role[]> {
    const result = await db.query<Role>(
      `SELECT r.* FROM roles r
       INNER JOIN user_roles ur ON r.id = ur.role_id
       WHERE ur.user_id = $1 AND (ur.expires_at IS NULL OR ur.expires_at > CURRENT_TIMESTAMP)
       ORDER BY r.name`,
      [userId]
    );
    return result.rows;
  }

  /**
   * Get all permissions
   */
  async getPermissions(): Promise<Permission[]> {
    const result = await db.query<Permission>(
      `SELECT * FROM permissions ORDER BY resource, action`
    );
    return result.rows;
  }

  /**
   * Get user permissions (including inherited from roles)
   */
  async getUserPermissions(userId: string): Promise<Permission[]> {
    const result = await db.query<Permission>(
      `SELECT DISTINCT p.* FROM permissions p
       INNER JOIN role_permissions rp ON p.id = rp.permission_id
       INNER JOIN user_roles ur ON rp.role_id = ur.role_id
       WHERE ur.user_id = $1 AND (ur.expires_at IS NULL OR ur.expires_at > CURRENT_TIMESTAMP)
       ORDER BY p.resource, p.action`,
      [userId]
    );
    return result.rows;
  }

  /**
   * Check if user has permission
   */
  async userHasPermission(userId: string, permissionName: string): Promise<boolean> {
    const result = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM permissions p
       INNER JOIN role_permissions rp ON p.id = rp.permission_id
       INNER JOIN user_roles ur ON rp.role_id = ur.role_id
       WHERE ur.user_id = $1 AND p.name = $2
         AND (ur.expires_at IS NULL OR ur.expires_at > CURRENT_TIMESTAMP)`,
      [userId, permissionName]
    );

    return parseInt(result.rows[0].count, 10) > 0;
  }

  /**
   * Check if user has role
   */
  async userHasRole(userId: string, roleName: string): Promise<boolean> {
    const result = await db.query<{ count: string }>(
      `SELECT COUNT(*) as count FROM roles r
       INNER JOIN user_roles ur ON r.id = ur.role_id
       WHERE ur.user_id = $1 AND r.name = $2
         AND (ur.expires_at IS NULL OR ur.expires_at > CURRENT_TIMESTAMP)`,
      [userId, roleName]
    );

    return parseInt(result.rows[0].count, 10) > 0;
  }

  /**
   * Create a group
   */
  async createGroup(
    name: string,
    description: string | undefined,
    parentGroupId: string | undefined,
    createdBy: string
  ): Promise<Group> {
    const result = await db.query<Group>(
      `INSERT INTO groups (name, description, parent_group_id)
       VALUES ($1, $2, $3)
       RETURNING *`,
      [name, description || null, parentGroupId || null]
    );

    const group = result.rows[0];

    await auditService.log({
      user_id: createdBy,
      action: 'group.create',
      resource_type: 'groups',
      resource_id: group.id,
      details: { name, parentGroupId },
      status: 'success',
    });

    logger.info('Group created', { groupId: group.id, name });
    return group;
  }

  /**
   * Add user to group
   */
  async addUserToGroup(userId: string, groupId: string, addedBy: string): Promise<void> {
    await db.query(
      `INSERT INTO user_groups (user_id, group_id)
       VALUES ($1, $2)
       ON CONFLICT (user_id, group_id) DO NOTHING`,
      [userId, groupId]
    );

    await auditService.log({
      user_id: addedBy,
      action: 'group.add_user',
      resource_type: 'groups',
      resource_id: groupId,
      details: { userId },
      status: 'success',
    });

    logger.info('User added to group', { userId, groupId });
  }

  /**
   * Remove user from group
   */
  async removeUserFromGroup(userId: string, groupId: string, removedBy: string): Promise<void> {
    await db.query(
      `DELETE FROM user_groups WHERE user_id = $1 AND group_id = $2`,
      [userId, groupId]
    );

    await auditService.log({
      user_id: removedBy,
      action: 'group.remove_user',
      resource_type: 'groups',
      resource_id: groupId,
      details: { userId },
      status: 'success',
    });

    logger.info('User removed from group', { userId, groupId });
  }

  /**
   * Assign role to group
   */
  async assignRoleToGroup(groupId: string, roleId: string, assignedBy: string): Promise<void> {
    await db.query(
      `INSERT INTO group_roles (group_id, role_id)
       VALUES ($1, $2)
       ON CONFLICT (group_id, role_id) DO NOTHING`,
      [groupId, roleId]
    );

    await auditService.log({
      user_id: assignedBy,
      action: 'group.assign_role',
      resource_type: 'groups',
      resource_id: groupId,
      details: { roleId },
      status: 'success',
    });

    logger.info('Role assigned to group', { groupId, roleId });
  }

  /**
   * Get user groups
   */
  async getUserGroups(userId: string): Promise<Group[]> {
    const result = await db.query<Group>(
      `SELECT g.* FROM groups g
       INNER JOIN user_groups ug ON g.id = ug.group_id
       WHERE ug.user_id = $1
       ORDER BY g.name`,
      [userId]
    );
    return result.rows;
  }

  /**
   * Get all groups
   */
  async getGroups(): Promise<Group[]> {
    const result = await db.query<Group>(`SELECT * FROM groups ORDER BY name`);
    return result.rows;
  }
}

export const rbacService = new RBACService();
