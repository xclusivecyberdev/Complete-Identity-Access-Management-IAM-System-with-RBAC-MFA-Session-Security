import { db } from '../config/database';
import { config } from '../config';
import {
  OAuth2Client,
  OAuth2AuthorizationCode,
  OAuth2AccessToken,
  OAuth2RefreshToken,
} from '../types';
import { CryptoUtils } from '../utils/crypto';
import { JWTUtils } from '../utils/jwt';
import { auditService } from './audit.service';
import { logger } from '../utils/logger';

export class OAuth2Service {
  /**
   * Register OAuth2 client
   */
  async registerClient(
    name: string,
    description: string | undefined,
    redirectUris: string[],
    allowedScopes: string[],
    ownerId: string
  ): Promise<{ client: OAuth2Client; clientSecret: string }> {
    const clientId = `client_${CryptoUtils.generateToken(16)}`;
    const clientSecret = CryptoUtils.generateClientSecret();
    const clientSecretHash = await CryptoUtils.hashPassword(clientSecret);

    const result = await db.query<OAuth2Client>(
      `INSERT INTO oauth2_clients
      (client_id, client_secret, name, description, owner_id, redirect_uris, allowed_scopes)
      VALUES ($1, $2, $3, $4, $5, $6, $7)
      RETURNING *`,
      [
        clientId,
        clientSecretHash,
        name,
        description || null,
        ownerId,
        redirectUris,
        allowedScopes,
      ]
    );

    const client = result.rows[0];

    await auditService.log({
      user_id: ownerId,
      action: 'oauth2.client.create',
      resource_type: 'oauth2_clients',
      resource_id: client.id,
      details: { name, clientId },
      status: 'success',
    });

    logger.info('OAuth2 client registered', { clientId, name });

    return { client, clientSecret };
  }

  /**
   * Get OAuth2 client by client_id
   */
  async getClientByClientId(clientId: string): Promise<OAuth2Client | null> {
    const result = await db.query<OAuth2Client>(
      `SELECT * FROM oauth2_clients WHERE client_id = $1 AND is_active = true`,
      [clientId]
    );
    return result.rows[0] || null;
  }

  /**
   * Verify client credentials
   */
  async verifyClientCredentials(clientId: string, clientSecret: string): Promise<boolean> {
    const client = await this.getClientByClientId(clientId);
    if (!client) {
      return false;
    }

    return await CryptoUtils.verifyPassword(clientSecret, client.client_secret);
  }

  /**
   * Create authorization code
   */
  async createAuthorizationCode(
    clientId: string,
    userId: string,
    redirectUri: string,
    scope: string[],
    codeChallenge?: string,
    codeChallengeMethod?: string
  ): Promise<string> {
    const client = await this.getClientByClientId(clientId);
    if (!client) {
      throw new Error('Invalid client');
    }

    // Verify redirect URI
    if (!client.redirect_uris.includes(redirectUri)) {
      throw new Error('Invalid redirect URI');
    }

    // Verify scopes
    const invalidScopes = scope.filter((s) => !client.allowed_scopes.includes(s));
    if (invalidScopes.length > 0) {
      throw new Error(`Invalid scopes: ${invalidScopes.join(', ')}`);
    }

    // Generate authorization code
    const code = CryptoUtils.generateToken(32);
    const expiresAt = new Date(Date.now() + config.oauth2.authorizationCodeLifetime * 1000);

    await db.query(
      `INSERT INTO oauth2_authorization_codes
      (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        code,
        client.id,
        userId,
        redirectUri,
        scope,
        codeChallenge || null,
        codeChallengeMethod || null,
        expiresAt,
      ]
    );

    logger.info('Authorization code created', { clientId, userId });
    return code;
  }

  /**
   * Exchange authorization code for tokens
   */
  async exchangeAuthorizationCode(
    code: string,
    clientId: string,
    clientSecret: string,
    redirectUri: string,
    codeVerifier?: string
  ): Promise<{
    access_token: string;
    refresh_token: string;
    id_token?: string;
    token_type: string;
    expires_in: number;
  }> {
    // Verify client credentials
    const isValidClient = await this.verifyClientCredentials(clientId, clientSecret);
    if (!isValidClient) {
      throw new Error('Invalid client credentials');
    }

    const client = await this.getClientByClientId(clientId);
    if (!client) {
      throw new Error('Client not found');
    }

    // Get authorization code
    const result = await db.query<OAuth2AuthorizationCode>(
      `SELECT ac.*, c.id as client_db_id FROM oauth2_authorization_codes ac
       JOIN oauth2_clients c ON ac.client_id = c.id
       WHERE ac.code = $1 AND c.client_id = $2 AND ac.redirect_uri = $3
         AND ac.used = false AND ac.expires_at > CURRENT_TIMESTAMP`,
      [code, clientId, redirectUri]
    );

    if (result.rows.length === 0) {
      throw new Error('Invalid or expired authorization code');
    }

    const authCode = result.rows[0];

    // Verify PKCE if code_challenge was provided
    if (authCode.code_challenge) {
      if (!codeVerifier) {
        throw new Error('Code verifier required');
      }

      const isValid = CryptoUtils.verifyCodeChallenge(
        codeVerifier,
        authCode.code_challenge,
        (authCode.code_challenge_method as 'plain' | 'S256') || 'S256'
      );

      if (!isValid) {
        throw new Error('Invalid code verifier');
      }
    }

    // Mark code as used
    await db.query(
      `UPDATE oauth2_authorization_codes SET used = true WHERE code = $1`,
      [code]
    );

    // Generate tokens
    const accessToken = CryptoUtils.generateToken(32);
    const refreshToken = CryptoUtils.generateToken(32);

    const accessTokenExpiresAt = new Date(
      Date.now() + config.oauth2.accessTokenLifetime * 1000
    );
    const refreshTokenExpiresAt = new Date(
      Date.now() + config.oauth2.refreshTokenLifetime * 1000
    );

    // Store tokens
    await db.query(
      `INSERT INTO oauth2_access_tokens (token, client_id, user_id, scope, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [accessToken, authCode.client_db_id, authCode.user_id, authCode.scope, accessTokenExpiresAt]
    );

    await db.query(
      `INSERT INTO oauth2_refresh_tokens (token, client_id, user_id, scope, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [refreshToken, authCode.client_db_id, authCode.user_id, authCode.scope, refreshTokenExpiresAt]
    );

    // Generate ID token if 'openid' scope is requested
    let idToken: string | undefined;
    if (authCode.scope.includes('openid')) {
      // Get user info
      const userResult = await db.query<{ email: string; username: string }>(
        `SELECT email, username FROM users WHERE id = $1`,
        [authCode.user_id]
      );

      if (userResult.rows.length > 0) {
        const user = userResult.rows[0];
        idToken = JWTUtils.generateIdToken(
          authCode.user_id,
          user.email,
          user.username,
          clientId
        );
      }
    }

    await auditService.log({
      user_id: authCode.user_id,
      action: 'oauth2.token.exchange',
      resource_type: 'oauth2_clients',
      resource_id: client.id,
      details: { clientId, scope: authCode.scope },
      status: 'success',
    });

    logger.info('Authorization code exchanged for tokens', {
      clientId,
      userId: authCode.user_id,
    });

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      id_token: idToken,
      token_type: 'Bearer',
      expires_in: config.oauth2.accessTokenLifetime,
    };
  }

  /**
   * Refresh access token
   */
  async refreshAccessToken(
    refreshToken: string,
    clientId: string,
    clientSecret: string
  ): Promise<{
    access_token: string;
    refresh_token: string;
    token_type: string;
    expires_in: number;
  }> {
    // Verify client credentials
    const isValidClient = await this.verifyClientCredentials(clientId, clientSecret);
    if (!isValidClient) {
      throw new Error('Invalid client credentials');
    }

    const client = await this.getClientByClientId(clientId);
    if (!client) {
      throw new Error('Client not found');
    }

    // Get refresh token
    const result = await db.query<OAuth2RefreshToken>(
      `SELECT rt.*, c.client_id as client_client_id FROM oauth2_refresh_tokens rt
       JOIN oauth2_clients c ON rt.client_id = c.id
       WHERE rt.token = $1 AND c.client_id = $2
         AND rt.revoked = false AND rt.expires_at > CURRENT_TIMESTAMP`,
      [refreshToken, clientId]
    );

    if (result.rows.length === 0) {
      throw new Error('Invalid or expired refresh token');
    }

    const oldRefreshToken = result.rows[0];

    // Generate new tokens
    const newAccessToken = CryptoUtils.generateToken(32);
    const newRefreshToken = CryptoUtils.generateToken(32);

    const accessTokenExpiresAt = new Date(
      Date.now() + config.oauth2.accessTokenLifetime * 1000
    );
    const refreshTokenExpiresAt = new Date(
      Date.now() + config.oauth2.refreshTokenLifetime * 1000
    );

    // Revoke old refresh token
    await db.query(
      `UPDATE oauth2_refresh_tokens SET revoked = true WHERE token = $1`,
      [refreshToken]
    );

    // Store new tokens
    await db.query(
      `INSERT INTO oauth2_access_tokens (token, client_id, user_id, scope, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        newAccessToken,
        oldRefreshToken.client_id,
        oldRefreshToken.user_id,
        oldRefreshToken.scope,
        accessTokenExpiresAt,
      ]
    );

    await db.query(
      `INSERT INTO oauth2_refresh_tokens (token, client_id, user_id, scope, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        newRefreshToken,
        oldRefreshToken.client_id,
        oldRefreshToken.user_id,
        oldRefreshToken.scope,
        refreshTokenExpiresAt,
      ]
    );

    logger.info('Access token refreshed', {
      clientId,
      userId: oldRefreshToken.user_id,
    });

    return {
      access_token: newAccessToken,
      refresh_token: newRefreshToken,
      token_type: 'Bearer',
      expires_in: config.oauth2.accessTokenLifetime,
    };
  }

  /**
   * Verify OAuth2 access token
   */
  async verifyAccessToken(token: string): Promise<OAuth2AccessToken | null> {
    const result = await db.query<OAuth2AccessToken>(
      `SELECT * FROM oauth2_access_tokens
       WHERE token = $1 AND revoked = false AND expires_at > CURRENT_TIMESTAMP`,
      [token]
    );

    return result.rows[0] || null;
  }

  /**
   * Revoke token
   */
  async revokeToken(token: string, tokenTypeHint?: 'access_token' | 'refresh_token'): Promise<void> {
    if (tokenTypeHint === 'access_token' || !tokenTypeHint) {
      await db.query(
        `UPDATE oauth2_access_tokens SET revoked = true WHERE token = $1`,
        [token]
      );
    }

    if (tokenTypeHint === 'refresh_token' || !tokenTypeHint) {
      await db.query(
        `UPDATE oauth2_refresh_tokens SET revoked = true WHERE token = $1`,
        [token]
      );
    }

    logger.info('OAuth2 token revoked', { tokenTypeHint });
  }

  /**
   * Get client's active tokens for a user
   */
  async getUserClientTokens(userId: string, clientId: string): Promise<{
    accessTokens: OAuth2AccessToken[];
    refreshTokens: OAuth2RefreshToken[];
  }> {
    const client = await this.getClientByClientId(clientId);
    if (!client) {
      throw new Error('Client not found');
    }

    const accessTokens = await db.query<OAuth2AccessToken>(
      `SELECT * FROM oauth2_access_tokens
       WHERE user_id = $1 AND client_id = $2 AND revoked = false AND expires_at > CURRENT_TIMESTAMP
       ORDER BY created_at DESC`,
      [userId, client.id]
    );

    const refreshTokens = await db.query<OAuth2RefreshToken>(
      `SELECT * FROM oauth2_refresh_tokens
       WHERE user_id = $1 AND client_id = $2 AND revoked = false AND expires_at > CURRENT_TIMESTAMP
       ORDER BY created_at DESC`,
      [userId, client.id]
    );

    return {
      accessTokens: accessTokens.rows,
      refreshTokens: refreshTokens.rows,
    };
  }

  /**
   * Get user's authorized clients
   */
  async getUserAuthorizedClients(userId: string): Promise<OAuth2Client[]> {
    const result = await db.query<OAuth2Client>(
      `SELECT DISTINCT c.* FROM oauth2_clients c
       INNER JOIN oauth2_access_tokens at ON c.id = at.client_id
       WHERE at.user_id = $1 AND at.revoked = false AND at.expires_at > CURRENT_TIMESTAMP`,
      [userId]
    );

    return result.rows;
  }

  /**
   * Revoke all user tokens for a client
   */
  async revokeUserClientAccess(userId: string, clientId: string): Promise<void> {
    const client = await this.getClientByClientId(clientId);
    if (!client) {
      throw new Error('Client not found');
    }

    await db.query(
      `UPDATE oauth2_access_tokens SET revoked = true
       WHERE user_id = $1 AND client_id = $2`,
      [userId, client.id]
    );

    await db.query(
      `UPDATE oauth2_refresh_tokens SET revoked = true
       WHERE user_id = $1 AND client_id = $2`,
      [userId, client.id]
    );

    logger.info('User client access revoked', { userId, clientId });
  }

  /**
   * Get all OAuth2 clients (for admin)
   */
  async getAllClients(): Promise<OAuth2Client[]> {
    const result = await db.query<OAuth2Client>(
      `SELECT * FROM oauth2_clients ORDER BY created_at DESC`
    );
    return result.rows;
  }

  /**
   * Update OAuth2 client
   */
  async updateClient(
    clientId: string,
    updates: {
      name?: string;
      description?: string;
      redirect_uris?: string[];
      allowed_scopes?: string[];
      is_active?: boolean;
    },
    updatedBy: string
  ): Promise<OAuth2Client> {
    const client = await this.getClientByClientId(clientId);
    if (!client) {
      throw new Error('Client not found');
    }

    const setClauses: string[] = [];
    const values: any[] = [];
    let paramCount = 1;

    if (updates.name) {
      setClauses.push(`name = $${paramCount++}`);
      values.push(updates.name);
    }

    if (updates.description !== undefined) {
      setClauses.push(`description = $${paramCount++}`);
      values.push(updates.description);
    }

    if (updates.redirect_uris) {
      setClauses.push(`redirect_uris = $${paramCount++}`);
      values.push(updates.redirect_uris);
    }

    if (updates.allowed_scopes) {
      setClauses.push(`allowed_scopes = $${paramCount++}`);
      values.push(updates.allowed_scopes);
    }

    if (updates.is_active !== undefined) {
      setClauses.push(`is_active = $${paramCount++}`);
      values.push(updates.is_active);
    }

    values.push(client.id);

    const result = await db.query<OAuth2Client>(
      `UPDATE oauth2_clients
       SET ${setClauses.join(', ')}, updated_at = CURRENT_TIMESTAMP
       WHERE id = $${paramCount}
       RETURNING *`,
      values
    );

    await auditService.log({
      user_id: updatedBy,
      action: 'oauth2.client.update',
      resource_type: 'oauth2_clients',
      resource_id: client.id,
      details: { clientId, updates },
      status: 'success',
    });

    logger.info('OAuth2 client updated', { clientId });
    return result.rows[0];
  }
}

export const oauth2Service = new OAuth2Service();
