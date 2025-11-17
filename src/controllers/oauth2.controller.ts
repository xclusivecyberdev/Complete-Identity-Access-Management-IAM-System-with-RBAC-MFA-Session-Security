import { Request, Response } from 'express';
import { oauth2Service } from '../services/oauth2.service';
import { Validators } from '../utils/validators';
import { logger } from '../utils/logger';

export class OAuth2Controller {
  async authorize(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.oauth2AuthorizeSchema, req.query);

      // In a real implementation, this would show a consent screen
      // For now, we'll auto-approve for demonstration
      const code = await oauth2Service.createAuthorizationCode(
        data.client_id,
        req.user!.id,
        data.redirect_uri,
        data.scope.split(' '),
        data.code_challenge,
        data.code_challenge_method
      );

      // Redirect with authorization code
      const redirectUrl = new URL(data.redirect_uri);
      redirectUrl.searchParams.append('code', code);
      redirectUrl.searchParams.append('state', data.state);

      res.redirect(redirectUrl.toString());
    } catch (error: any) {
      logger.error('OAuth2 authorize error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  async token(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.oauth2TokenSchema, req.body);

      let tokens;

      if (data.grant_type === 'authorization_code') {
        tokens = await oauth2Service.exchangeAuthorizationCode(
          data.code!,
          data.client_id,
          data.client_secret,
          data.redirect_uri!,
          data.code_verifier
        );
      } else if (data.grant_type === 'refresh_token') {
        tokens = await oauth2Service.refreshAccessToken(
          data.refresh_token!,
          data.client_id,
          data.client_secret
        );
      } else {
        res.status(400).json({ error: 'Unsupported grant type' });
        return;
      }

      res.status(200).json(tokens);
    } catch (error: any) {
      logger.error('OAuth2 token error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  async revoke(req: Request, res: Response): Promise<void> {
    try {
      const { token, token_type_hint } = req.body;

      if (!token) {
        res.status(400).json({ error: 'Token required' });
        return;
      }

      await oauth2Service.revokeToken(token, token_type_hint);
      res.status(200).json({ message: 'Token revoked successfully' });
    } catch (error: any) {
      logger.error('OAuth2 revoke error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  async registerClient(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.createOAuth2ClientSchema, req.body);

      const { client, clientSecret } = await oauth2Service.registerClient(
        data.name,
        data.description,
        data.redirect_uris,
        data.allowed_scopes,
        req.user!.id
      );

      res.status(201).json({
        client,
        clientSecret,
        message: 'Client registered successfully. Save the client secret - it will not be shown again.',
      });
    } catch (error: any) {
      logger.error('OAuth2 register client error', { error: error.message });
      res.status(400).json({ error: error.message });
    }
  }

  async getMyClients(req: Request, res: Response): Promise<void> {
    try {
      const clients = await oauth2Service.getUserAuthorizedClients(req.user!.id);
      res.status(200).json({ clients });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async revokeClientAccess(req: Request, res: Response): Promise<void> {
    try {
      const { clientId } = req.params;
      await oauth2Service.revokeUserClientAccess(req.user!.id, clientId);
      res.status(200).json({ message: 'Client access revoked successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }
}

export const oauth2Controller = new OAuth2Controller();
