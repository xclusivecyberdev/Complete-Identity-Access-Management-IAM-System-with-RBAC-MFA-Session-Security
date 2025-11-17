import { Router } from 'express';
import { oauth2Controller } from '../controllers/oauth2.controller';
import { authenticate, optionalAuthenticate } from '../middleware/auth.middleware';
import { asyncHandler } from '../middleware/error.middleware';

const router = Router();

// OAuth2 endpoints
router.get('/authorize', authenticate, asyncHandler(oauth2Controller.authorize.bind(oauth2Controller)));
router.post('/token', asyncHandler(oauth2Controller.token.bind(oauth2Controller)));
router.post('/revoke', asyncHandler(oauth2Controller.revoke.bind(oauth2Controller)));

// Client management
router.post('/clients', authenticate, asyncHandler(oauth2Controller.registerClient.bind(oauth2Controller)));
router.get('/clients', authenticate, asyncHandler(oauth2Controller.getMyClients.bind(oauth2Controller)));
router.delete('/clients/:clientId', authenticate, asyncHandler(oauth2Controller.revokeClientAccess.bind(oauth2Controller)));

export default router;
