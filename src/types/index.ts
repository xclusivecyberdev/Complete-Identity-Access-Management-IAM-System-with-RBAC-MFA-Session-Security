export interface User {
  id: string;
  email: string;
  username: string;
  password_hash: string;
  first_name?: string;
  last_name?: string;
  phone_number?: string;
  is_email_verified: boolean;
  is_phone_verified: boolean;
  is_active: boolean;
  is_locked: boolean;
  failed_login_attempts: number;
  last_failed_login?: Date;
  locked_until?: Date;
  last_login?: Date;
  last_password_change: Date;
  password_reset_token?: string;
  password_reset_expires?: Date;
  email_verification_token?: string;
  email_verification_expires?: Date;
  created_at: Date;
  updated_at: Date;
  deleted_at?: Date;
}

export interface Role {
  id: string;
  name: string;
  description?: string;
  is_system_role: boolean;
  created_at: Date;
  updated_at: Date;
}

export interface Permission {
  id: string;
  name: string;
  resource: string;
  action: string;
  description?: string;
  created_at: Date;
}

export interface UserRole {
  id: string;
  user_id: string;
  role_id: string;
  assigned_by?: string;
  assigned_at: Date;
  expires_at?: Date;
}

export interface RolePermission {
  id: string;
  role_id: string;
  permission_id: string;
  created_at: Date;
}

export interface Group {
  id: string;
  name: string;
  description?: string;
  parent_group_id?: string;
  created_at: Date;
  updated_at: Date;
}

export interface MFAMethod {
  id: string;
  user_id: string;
  method_type: 'totp' | 'sms' | 'email';
  is_enabled: boolean;
  is_primary: boolean;
  secret?: string;
  phone_number?: string;
  email?: string;
  backup_codes?: string[];
  created_at: Date;
  last_used?: Date;
}

export interface TrustedDevice {
  id: string;
  user_id: string;
  device_fingerprint: string;
  device_name?: string;
  user_agent?: string;
  ip_address?: string;
  country?: string;
  city?: string;
  is_trusted: boolean;
  trust_expires?: Date;
  first_seen: Date;
  last_seen: Date;
}

export interface Session {
  id: string;
  user_id: string;
  refresh_token: string;
  access_token_jti?: string;
  device_fingerprint?: string;
  ip_address?: string;
  user_agent?: string;
  country?: string;
  city?: string;
  is_active: boolean;
  last_activity: Date;
  created_at: Date;
  expires_at: Date;
}

export interface LoginHistory {
  id: string;
  user_id?: string;
  email: string;
  ip_address?: string;
  user_agent?: string;
  device_fingerprint?: string;
  country?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  login_method: string;
  mfa_used: boolean;
  mfa_method?: string;
  success: boolean;
  failure_reason?: string;
  risk_score: number;
  created_at: Date;
}

export interface OAuth2Client {
  id: string;
  client_id: string;
  client_secret: string;
  name: string;
  description?: string;
  owner_id?: string;
  redirect_uris: string[];
  allowed_grant_types: string[];
  allowed_scopes: string[];
  is_trusted: boolean;
  is_active: boolean;
  logo_url?: string;
  website_url?: string;
  privacy_policy_url?: string;
  terms_of_service_url?: string;
  created_at: Date;
  updated_at: Date;
}

export interface OAuth2AuthorizationCode {
  id: string;
  code: string;
  client_id: string;
  user_id: string;
  redirect_uri: string;
  scope: string[];
  code_challenge?: string;
  code_challenge_method?: string;
  expires_at: Date;
  created_at: Date;
  used: boolean;
}

export interface OAuth2AccessToken {
  id: string;
  token: string;
  client_id: string;
  user_id: string;
  scope: string[];
  expires_at: Date;
  created_at: Date;
  revoked: boolean;
}

export interface OAuth2RefreshToken {
  id: string;
  token: string;
  client_id: string;
  user_id: string;
  scope: string[];
  expires_at: Date;
  created_at: Date;
  revoked: boolean;
}

export interface AuditLog {
  id: string;
  user_id?: string;
  action: string;
  resource_type?: string;
  resource_id?: string;
  details?: Record<string, any>;
  ip_address?: string;
  user_agent?: string;
  status: string;
  error_message?: string;
  created_at: Date;
}

export interface SecurityEvent {
  id: string;
  user_id?: string;
  event_type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description?: string;
  metadata?: Record<string, any>;
  ip_address?: string;
  resolved: boolean;
  resolved_at?: Date;
  resolved_by?: string;
  created_at: Date;
}

export interface ApiKey {
  id: string;
  user_id: string;
  name: string;
  key_hash: string;
  key_prefix: string;
  scopes: string[];
  last_used?: Date;
  expires_at?: Date;
  is_active: boolean;
  created_at: Date;
}

export interface JWTPayload {
  sub: string; // user_id
  email: string;
  username: string;
  roles: string[];
  permissions: string[];
  jti: string; // JWT ID
  iat: number; // Issued at
  exp: number; // Expiration
  type: 'access' | 'refresh';
}

export interface DeviceInfo {
  fingerprint: string;
  name?: string;
  userAgent: string;
  ip: string;
  country?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
}

export interface RiskAssessment {
  score: number;
  factors: {
    newDevice: boolean;
    newLocation: boolean;
    impossibleTravel: boolean;
    suspiciousIp: boolean;
    unusualTime: boolean;
    velocityAnomaly: boolean;
  };
  requireMfa: boolean;
}

export interface RegisterDTO {
  email: string;
  username: string;
  password: string;
  first_name?: string;
  last_name?: string;
  phone_number?: string;
}

export interface LoginDTO {
  email: string;
  password: string;
  device_fingerprint?: string;
  mfa_code?: string;
  remember_me?: boolean;
}

export interface PasswordResetRequestDTO {
  email: string;
}

export interface PasswordResetDTO {
  token: string;
  new_password: string;
}

export interface ChangePasswordDTO {
  current_password: string;
  new_password: string;
}

export interface UpdateProfileDTO {
  first_name?: string;
  last_name?: string;
  phone_number?: string;
}

export interface SetupTOTPDTO {
  user_id: string;
}

export interface VerifyTOTPDTO {
  user_id: string;
  token: string;
}

export interface SetupSMSDTO {
  user_id: string;
  phone_number: string;
}

export interface VerifySMSDTO {
  user_id: string;
  code: string;
}

export interface CreateRoleDTO {
  name: string;
  description?: string;
  permission_ids: string[];
}

export interface AssignRoleDTO {
  user_id: string;
  role_id: string;
  expires_at?: Date;
}

export interface CreateOAuth2ClientDTO {
  name: string;
  description?: string;
  redirect_uris: string[];
  allowed_scopes: string[];
  logo_url?: string;
  website_url?: string;
}

export interface OAuth2AuthorizeDTO {
  client_id: string;
  redirect_uri: string;
  response_type: string;
  scope: string;
  state: string;
  code_challenge?: string;
  code_challenge_method?: string;
}

export interface OAuth2TokenDTO {
  grant_type: string;
  code?: string;
  refresh_token?: string;
  client_id: string;
  client_secret: string;
  redirect_uri?: string;
  code_verifier?: string;
}
