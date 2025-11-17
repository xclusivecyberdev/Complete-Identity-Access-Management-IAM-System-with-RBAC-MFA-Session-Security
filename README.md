# Enterprise Identity & Access Management (IAM) System

A complete, production-ready Identity and Access Management system with advanced authentication, authorization, MFA, OAuth2/OIDC server capabilities, and comprehensive security features.

## 🚀 Features

### Authentication & User Management
- **Secure User Registration** with email verification
- **Password Management** with reset flow and strong hashing (bcrypt)
- **Rate-Limited Login** with credential stuffing protection
- **Session Management** with JWT access/refresh tokens
- **IP Binding** and idle timeout detection
- **Login History** and device tracking

### Multi-Factor Authentication (MFA)
- **TOTP** (Google Authenticator, Authy, etc.)
- **SMS OTP** via Twilio integration
- **Backup Codes** for account recovery
- **Device Fingerprinting** and trusted device management
- **Adaptive Authentication** with risk scoring
  - New device detection
  - Impossible travel detection
  - Velocity anomaly detection
  - Geographic anomaly detection

### Role-Based Access Control (RBAC)
- **Flexible Roles & Permissions** system
- **Groups** with hierarchical inheritance
- **Resource-Based Policies**
- **Time-Limited Role Assignments**
- **Permission Checking** at API level

### OAuth2 & OpenID Connect
- **Authorization Code Flow** with PKCE support
- **Refresh Token** flow
- **ID Tokens** for OpenID Connect
- **Client Registration** and management
- **Token Revocation**
- **Multiple Scopes** support

### Security & Monitoring
- **Comprehensive Audit Logging**
- **Security Event Tracking**
- **Security Dashboard** with metrics
- **Suspicious Activity Detection**
- **Account Lockout** after failed attempts
- **Session Revocation** (single or all devices)

### Admin Console
- **User Management** (activate, deactivate, lock, delete)
- **Role Management** (create, update, delete, assign)
- **Permission Management**
- **Audit Log Viewing**
- **Security Event Management**
- **Dashboard Analytics**

## 📋 Prerequisites

- Node.js 18+
- PostgreSQL 15+
- Redis 7+
- Docker & Docker Compose (for containerized deployment)

## 🛠️ Installation

### Option 1: Docker Compose (Recommended)

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd Complete-Identity-Access-Management-IAM-System-with-RBAC-MFA-Session-Security
   ```

2. **Configure environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

3. **Start services**
   ```bash
   docker-compose up -d
   ```

4. **Initialize database**
   ```bash
   # The database schema is automatically applied on first run
   # Check logs: docker-compose logs postgres
   ```

5. **Access the API**
   - API: http://localhost:80 (via Nginx)
   - Direct Backend: http://localhost:3000
   - PostgreSQL: localhost:5432
   - Redis: localhost:6379

### Option 2: Local Development

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Set up PostgreSQL database**
   ```bash
   createdb iam_system
   psql iam_system < database/schema.sql
   ```

3. **Start Redis**
   ```bash
   redis-server
   ```

4. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

5. **Run development server**
   ```bash
   npm run dev
   ```

## 📚 API Documentation

### Base URL
```
http://localhost:3000/api/v1
```

### Authentication Endpoints

#### Register User
```http
POST /api/v1/auth/register
Content-Type: application/json

{
  "email": "user@example.com",
  "username": "johndoe",
  "password": "SecureP@ssw0rd!",
  "first_name": "John",
  "last_name": "Doe"
}
```

#### Login
```http
POST /api/v1/auth/login
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "SecureP@ssw0rd!",
  "mfa_code": "123456" (optional)
}
```

Response:
```json
{
  "message": "Login successful",
  "accessToken": "eyJhbGciOiJIUzI1NiIs...",
  "refreshToken": "eyJhbGciOiJIUzI1NiIs...",
  "user": {
    "id": "uuid",
    "email": "user@example.com",
    "username": "johndoe"
  }
}
```

#### Refresh Token
```http
POST /api/v1/auth/refresh
Content-Type: application/json

{
  "refreshToken": "eyJhbGciOiJIUzI1NiIs..."
}
```

#### Verify Email
```http
GET /api/v1/auth/verify-email?token=<verification-token>
```

#### Request Password Reset
```http
POST /api/v1/auth/password-reset-request
Content-Type: application/json

{
  "email": "user@example.com"
}
```

#### Reset Password
```http
POST /api/v1/auth/password-reset
Content-Type: application/json

{
  "token": "<reset-token>",
  "new_password": "NewSecureP@ssw0rd!"
}
```

### MFA Endpoints

#### Setup TOTP (Google Authenticator)
```http
POST /api/v1/mfa/totp/setup
Authorization: Bearer <access-token>
```

Response:
```json
{
  "secret": "JBSWY3DPEHPK3PXP",
  "qrCode": "data:image/png;base64,...",
  "backupCodes": ["XXXX-XXXX", "YYYY-YYYY", ...]
}
```

#### Verify and Enable TOTP
```http
POST /api/v1/mfa/totp/verify
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "token": "123456"
}
```

#### Setup SMS MFA
```http
POST /api/v1/mfa/sms/setup
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "phone_number": "+1234567890"
}
```

#### Verify SMS MFA
```http
POST /api/v1/mfa/sms/verify
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "code": "123456"
}
```

### User Management Endpoints

#### Get Profile
```http
GET /api/v1/user/profile
Authorization: Bearer <access-token>
```

#### Update Profile
```http
PUT /api/v1/user/profile
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "first_name": "Jane",
  "last_name": "Smith",
  "phone_number": "+1234567890"
}
```

#### Change Password
```http
POST /api/v1/user/change-password
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "current_password": "OldP@ssw0rd!",
  "new_password": "NewSecureP@ssw0rd!"
}
```

#### Get Sessions
```http
GET /api/v1/user/sessions
Authorization: Bearer <access-token>
```

#### Revoke Session
```http
DELETE /api/v1/user/sessions/<session-id>
Authorization: Bearer <access-token>
```

#### Revoke All Sessions
```http
DELETE /api/v1/user/sessions
Authorization: Bearer <access-token>
```

### Admin Endpoints (Requires Admin Role)

#### Get All Users
```http
GET /api/v1/admin/users?limit=50&offset=0&search=john
Authorization: Bearer <admin-access-token>
```

#### Lock User
```http
POST /api/v1/admin/users/<user-id>/lock
Authorization: Bearer <admin-access-token>
Content-Type: application/json

{
  "duration": 30
}
```

#### Create Role
```http
POST /api/v1/admin/roles
Authorization: Bearer <admin-access-token>
Content-Type: application/json

{
  "name": "moderator",
  "description": "Moderator role with limited admin access",
  "permission_ids": ["<permission-uuid>", ...]
}
```

#### Assign Role to User
```http
POST /api/v1/admin/roles/assign
Authorization: Bearer <admin-access-token>
Content-Type: application/json

{
  "user_id": "<user-uuid>",
  "role_id": "<role-uuid>",
  "expires_at": "2024-12-31T23:59:59Z" (optional)
}
```

#### Get Audit Logs
```http
GET /api/v1/admin/audit-logs?user_id=<uuid>&action=user.login&limit=100
Authorization: Bearer <admin-access-token>
```

#### Get Security Dashboard
```http
GET /api/v1/admin/dashboard?days=7
Authorization: Bearer <admin-access-token>
```

### OAuth2 Endpoints

#### Register OAuth2 Client
```http
POST /api/v1/oauth2/clients
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "name": "My Application",
  "description": "My awesome app",
  "redirect_uris": ["https://myapp.com/callback"],
  "allowed_scopes": ["openid", "profile", "email"]
}
```

#### Authorize (Authorization Code Flow)
```http
GET /api/v1/oauth2/authorize?
  client_id=<client-id>&
  redirect_uri=https://myapp.com/callback&
  response_type=code&
  scope=openid profile email&
  state=<random-state>&
  code_challenge=<code-challenge>&
  code_challenge_method=S256
Authorization: Bearer <access-token>
```

#### Exchange Authorization Code for Tokens
```http
POST /api/v1/oauth2/token
Content-Type: application/json

{
  "grant_type": "authorization_code",
  "code": "<authorization-code>",
  "client_id": "<client-id>",
  "client_secret": "<client-secret>",
  "redirect_uri": "https://myapp.com/callback",
  "code_verifier": "<code-verifier>"
}
```

## 🏗️ Architecture

### System Architecture

```
┌─────────────┐
│   Client    │
│ (Browser/   │
│   Mobile)   │
└──────┬──────┘
       │
       │ HTTPS
       ▼
┌─────────────┐
│    Nginx    │ ← Reverse Proxy, TLS, Rate Limiting
│  (Port 80)  │
└──────┬──────┘
       │
       │ HTTP
       ▼
┌─────────────┐
│  Express    │
│  Backend    │ ← API, Auth, RBAC, OAuth2
│ (Port 3000) │
└──────┬──────┘
       │
       ├──────────┐
       │          │
       ▼          ▼
┌──────────┐  ┌──────────┐
│PostgreSQL│  │  Redis   │
│   DB     │  │  Cache   │
└──────────┘  └──────────┘
```

### Database Schema

See `database/schema.sql` for complete schema. Key tables:

- `users` - User accounts
- `roles` - Role definitions
- `permissions` - Permission definitions
- `user_roles` - User-role assignments
- `role_permissions` - Role-permission assignments
- `groups` - User groups
- `mfa_methods` - MFA configurations
- `trusted_devices` - Trusted device tracking
- `sessions` - Active sessions
- `login_history` - Login attempts
- `oauth2_clients` - OAuth2 client applications
- `oauth2_authorization_codes` - Authorization codes
- `oauth2_access_tokens` - Access tokens
- `oauth2_refresh_tokens` - Refresh tokens
- `audit_logs` - Audit trail
- `security_events` - Security incidents

## 🔒 Security Features

### Password Security
- **Bcrypt hashing** with configurable rounds (default: 12)
- **Password complexity** requirements enforced
- **Password history** tracking
- **Secure password reset** with time-limited tokens

### Rate Limiting
- **Global API** rate limiting (100 req/15min per IP)
- **Auth endpoints** strict limiting (5 req/15min)
- **Password reset** limiting (3 req/hour)
- **Redis-based** distributed rate limiting

### Session Security
- **JWT-based** sessions with short-lived access tokens (15min)
- **Refresh token** rotation
- **IP binding** (configurable)
- **Idle timeout** detection
- **Device fingerprinting**
- **Force logout** capability

### Adaptive Authentication
- **Risk scoring** based on:
  - New device
  - New location
  - Impossible travel
  - Velocity anomalies
  - Suspicious IP addresses
- **Automatic MFA** requirement for high-risk logins

### Account Security
- **Account lockout** after failed attempts
- **Email verification** required
- **Security alerts** for suspicious activity
- **Trusted device** management

## 🧪 Testing

Run tests:
```bash
npm test
```

Run with coverage:
```bash
npm test -- --coverage
```

## 📊 Monitoring & Logging

### Logging
All logs are written to:
- Console (development)
- Files (logs/combined.log, logs/error.log)
- Structured JSON format with timestamps

### Audit Trail
Every important action is logged to the `audit_logs` table:
- User registration, login, logout
- Password changes
- Role/permission changes
- MFA setup/changes
- OAuth2 client operations

### Security Events
Suspicious activities are logged to `security_events`:
- Failed login attempts
- Account lockouts
- Impossible travel detected
- MFA failures
- Session anomalies

## 🔧 Configuration

### Environment Variables

See `.env.example` for all available configuration options.

Key variables:
- `JWT_ACCESS_SECRET` - Secret for access tokens
- `JWT_REFRESH_SECRET` - Secret for refresh tokens
- `SESSION_SECRET` - Secret for sessions
- `SMTP_*` - Email configuration
- `TWILIO_*` - SMS configuration
- `BCRYPT_ROUNDS` - Password hashing rounds
- `MAX_LOGIN_ATTEMPTS` - Before lockout
- `RISK_SCORE_THRESHOLD` - For adaptive auth

## 🚀 Deployment

### Production Checklist

1. **Environment Variables**
   - Generate strong secrets for JWT_ACCESS_SECRET, JWT_REFRESH_SECRET, SESSION_SECRET
   - Configure SMTP for email
   - Configure Twilio for SMS
   - Set NODE_ENV=production

2. **Database**
   - Use managed PostgreSQL (AWS RDS, Azure Database, etc.)
   - Enable SSL connections
   - Set up backups
   - Configure connection pooling

3. **Redis**
   - Use managed Redis (AWS ElastiCache, Azure Cache, etc.)
   - Enable persistence
   - Set up replication

4. **SSL/TLS**
   - Obtain SSL certificates (Let's Encrypt, etc.)
   - Configure Nginx for HTTPS
   - Enable HSTS header
   - Redirect HTTP to HTTPS

5. **Security**
   - Enable firewall rules
   - Configure CORS properly
   - Use secrets manager
   - Enable audit logging
   - Set up monitoring/alerting

6. **Scaling**
   - Use load balancer
   - Run multiple backend instances
   - Use CDN for static assets
   - Implement caching strategy

## 📝 License

MIT License - see LICENSE file for details

## 🤝 Contributing

Contributions welcome! Please read CONTRIBUTING.md for guidelines.

## 📧 Support

For issues and questions, please open a GitHub issue.
