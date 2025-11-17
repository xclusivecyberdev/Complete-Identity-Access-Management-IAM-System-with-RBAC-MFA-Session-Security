import { Router } from 'express';
import { adminController } from '../controllers/admin.controller';
import { authenticate } from '../middleware/auth.middleware';
import { requireAnyRole } from '../middleware/authorization.middleware';
import { asyncHandler } from '../middleware/error.middleware';

const router = Router();

// All routes require authentication and admin role
router.use(authenticate);
router.use(requireAnyRole('admin', 'super_admin'));

// User Management
router.get('/users', asyncHandler(adminController.getAllUsers.bind(adminController)));
router.post('/users/:userId/activate', asyncHandler(adminController.activateUser.bind(adminController)));
router.post('/users/:userId/deactivate', asyncHandler(adminController.deactivateUser.bind(adminController)));
router.post('/users/:userId/lock', asyncHandler(adminController.lockUser.bind(adminController)));
router.post('/users/:userId/unlock', asyncHandler(adminController.unlockUser.bind(adminController)));
router.delete('/users/:userId', asyncHandler(adminController.deleteUser.bind(adminController)));

// Role Management
router.get('/roles', asyncHandler(adminController.getRoles.bind(adminController)));
router.post('/roles', asyncHandler(adminController.createRole.bind(adminController)));
router.put('/roles/:roleId', asyncHandler(adminController.updateRole.bind(adminController)));
router.delete('/roles/:roleId', asyncHandler(adminController.deleteRole.bind(adminController)));
router.post('/roles/assign', asyncHandler(adminController.assignRole.bind(adminController)));
router.delete('/roles/:userId/:roleId', asyncHandler(adminController.removeRole.bind(adminController)));

// Audit & Security
router.get('/audit-logs', asyncHandler(adminController.getAuditLogs.bind(adminController)));
router.get('/security-events', asyncHandler(adminController.getSecurityEvents.bind(adminController)));
router.get('/dashboard', asyncHandler(adminController.getDashboardMetrics.bind(adminController)));

// OAuth2 Management
router.get('/oauth2/clients', asyncHandler(adminController.getOAuth2Clients.bind(adminController)));

export default router;
