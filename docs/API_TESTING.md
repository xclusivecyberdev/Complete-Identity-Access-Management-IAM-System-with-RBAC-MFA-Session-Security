# API Testing Guide

## Testing with cURL

### 1. Register a New User

```bash
curl -X POST http://localhost:3000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com",
    "username": "testuser",
    "password": "SecureP@ssw0rd123!",
    "first_name": "Test",
    "last_name": "User"
  }'
```

### 2. Login

```bash
curl -X POST http://localhost:3000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com",
    "password": "SecureP@ssw0rd123!"
  }'
```

Save the `accessToken` from the response:
```bash
export ACCESS_TOKEN="eyJhbGciOiJIUzI1NiIs..."
```

### 3. Get Current User Profile

```bash
curl -X GET http://localhost:3000/api/v1/user/profile \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

### 4. Setup TOTP MFA

```bash
curl -X POST http://localhost:3000/api/v1/mfa/totp/setup \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

### 5. Verify TOTP (with code from authenticator app)

```bash
curl -X POST http://localhost:3000/api/v1/mfa/totp/verify \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "token": "123456"
  }'
```

### 6. Get User Sessions

```bash
curl -X GET http://localhost:3000/api/v1/user/sessions \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

### 7. Change Password

```bash
curl -X POST http://localhost:3000/api/v1/user/change-password \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "current_password": "SecureP@ssw0rd123!",
    "new_password": "NewSecureP@ssw0rd456!"
  }'
```

## Testing with Postman

### 1. Import Collection

Create a new Postman collection with these requests:

#### Environment Variables
```json
{
  "baseUrl": "http://localhost:3000/api/v1",
  "accessToken": "",
  "refreshToken": ""
}
```

#### Authentication
- **Register**: POST `{{baseUrl}}/auth/register`
- **Login**: POST `{{baseUrl}}/auth/login`
  - Test Script to save tokens:
  ```javascript
  pm.test("Login successful", function() {
    var jsonData = pm.response.json();
    pm.environment.set("accessToken", jsonData.accessToken);
    pm.environment.set("refreshToken", jsonData.refreshToken);
  });
  ```

#### User Management
- **Get Profile**: GET `{{baseUrl}}/user/profile`
  - Headers: `Authorization: Bearer {{accessToken}}`
- **Update Profile**: PUT `{{baseUrl}}/user/profile`
- **Change Password**: POST `{{baseUrl}}/user/change-password`

#### MFA
- **Setup TOTP**: POST `{{baseUrl}}/mfa/totp/setup`
- **Verify TOTP**: POST `{{baseUrl}}/mfa/totp/verify`
- **Setup SMS**: POST `{{baseUrl}}/mfa/sms/setup`
- **Verify SMS**: POST `{{baseUrl}}/mfa/sms/verify`

## Integration Tests

### Test Suite Structure

```javascript
// tests/integration/auth.test.ts
import request from 'supertest';
import app from '../../src/index';

describe('Authentication', () => {
  it('should register a new user', async () => {
    const response = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'test@example.com',
        username: 'testuser',
        password: 'SecureP@ssw0rd123!',
      })
      .expect(201);

    expect(response.body).toHaveProperty('user');
    expect(response.body.user.email).toBe('test@example.com');
  });

  it('should login with correct credentials', async () => {
    const response = await request(app)
      .post('/api/v1/auth/login')
      .send({
        email: 'test@example.com',
        password: 'SecureP@ssw0rd123!',
      })
      .expect(200);

    expect(response.body).toHaveProperty('accessToken');
    expect(response.body).toHaveProperty('refreshToken');
  });

  it('should reject login with incorrect password', async () => {
    await request(app)
      .post('/api/v1/auth/login')
      .send({
        email: 'test@example.com',
        password: 'WrongPassword!',
      })
      .expect(401);
  });
});
```

### Run Tests

```bash
npm test
```

## Load Testing with k6

```javascript
// load-test.js
import http from 'k6/http';
import { check, sleep } from 'k6';

export let options = {
  stages: [
    { duration: '30s', target: 20 },
    { duration: '1m', target: 50 },
    { duration: '30s', target: 0 },
  ],
};

export default function() {
  // Register
  let registerRes = http.post('http://localhost:3000/api/v1/auth/register', JSON.stringify({
    email: `test${__VU}@example.com`,
    username: `testuser${__VU}`,
    password: 'SecureP@ssw0rd123!',
  }), {
    headers: { 'Content-Type': 'application/json' },
  });

  check(registerRes, {
    'register status is 201': (r) => r.status === 201,
  });

  sleep(1);

  // Login
  let loginRes = http.post('http://localhost:3000/api/v1/auth/login', JSON.stringify({
    email: `test${__VU}@example.com`,
    password: 'SecureP@ssw0rd123!',
  }), {
    headers: { 'Content-Type': 'application/json' },
  });

  check(loginRes, {
    'login status is 200': (r) => r.status === 200,
    'has access token': (r) => r.json('accessToken') !== undefined,
  });

  let accessToken = loginRes.json('accessToken');

  sleep(1);

  // Get profile
  let profileRes = http.get('http://localhost:3000/api/v1/user/profile', {
    headers: {
      'Authorization': `Bearer ${accessToken}`,
    },
  });

  check(profileRes, {
    'profile status is 200': (r) => r.status === 200,
  });

  sleep(1);
}
```

Run load test:
```bash
k6 run load-test.js
```

## Security Testing

### 1. SQL Injection Test

```bash
# Try SQL injection in login
curl -X POST http://localhost:3000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com'\'' OR 1=1--",
    "password": "anything"
  }'

# Should return: "Invalid email or password" (safe)
```

### 2. Rate Limiting Test

```bash
# Send multiple rapid requests
for i in {1..10}; do
  curl -X POST http://localhost:3000/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"wrong"}'
  sleep 0.1
done

# Should eventually return 429 Too Many Requests
```

### 3. XSS Test

```bash
# Try XSS in registration
curl -X POST http://localhost:3000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com",
    "username": "<script>alert(\"XSS\")</script>",
    "password": "SecureP@ssw0rd123!"
  }'

# Should be sanitized or rejected
```

### 4. JWT Manipulation Test

```bash
# Try using an expired or manipulated token
curl -X GET http://localhost:3000/api/v1/user/profile \
  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake.token"

# Should return 401 Unauthorized
```

## OAuth2 Flow Testing

### 1. Register OAuth2 Client

```bash
curl -X POST http://localhost:3000/api/v1/oauth2/clients \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My Test App",
    "description": "Test application",
    "redirect_uris": ["http://localhost:4000/callback"],
    "allowed_scopes": ["openid", "profile", "email"]
  }'

# Save the client_id and client_secret
export CLIENT_ID="client_xxx"
export CLIENT_SECRET="cs_xxx"
```

### 2. Generate Code Challenge (for PKCE)

```bash
# Generate code verifier (random string)
CODE_VERIFIER=$(openssl rand -base64 32 | tr -d "=+/" | cut -c1-43)

# Generate code challenge (SHA256 hash)
CODE_CHALLENGE=$(echo -n $CODE_VERIFIER | openssl dgst -sha256 -binary | base64 | tr -d "=+/" | tr -d '\n')

export CODE_VERIFIER
export CODE_CHALLENGE
```

### 3. Authorization Request

```bash
# Visit this URL in browser (user must be logged in)
open "http://localhost:3000/api/v1/oauth2/authorize?client_id=$CLIENT_ID&redirect_uri=http://localhost:4000/callback&response_type=code&scope=openid%20profile%20email&state=random_state&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256"

# Will redirect to: http://localhost:4000/callback?code=xxx&state=random_state
# Save the code
export AUTH_CODE="xxx"
```

### 4. Exchange Code for Tokens

```bash
curl -X POST http://localhost:3000/api/v1/oauth2/token \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"authorization_code\",
    \"code\": \"$AUTH_CODE\",
    \"client_id\": \"$CLIENT_ID\",
    \"client_secret\": \"$CLIENT_SECRET\",
    \"redirect_uri\": \"http://localhost:4000/callback\",
    \"code_verifier\": \"$CODE_VERIFIER\"
  }"

# Response includes access_token, refresh_token, and id_token
```

## Common Test Scenarios

### Scenario 1: Complete User Journey

1. Register user
2. Verify email
3. Login
4. Setup MFA (TOTP)
5. Logout
6. Login again with MFA
7. View profile
8. Change password
9. View sessions
10. Logout all devices

### Scenario 2: Admin Operations

1. Login as admin
2. Create new role
3. Assign permissions to role
4. Create user
5. Assign role to user
6. View audit logs
7. Lock user account
8. Unlock user account

### Scenario 3: OAuth2 Integration

1. Register OAuth2 client
2. Initiate authorization flow
3. User grants consent
4. Exchange code for tokens
5. Access protected resources
6. Refresh access token
7. Revoke tokens

## Monitoring Test Results

```bash
# Check application logs
docker-compose logs -f backend | grep ERROR

# Check database
docker exec -it iam-postgres psql -U postgres -d iam_system -c "SELECT COUNT(*) FROM users;"

# Check Redis
docker exec -it iam-redis redis-cli INFO keyspace

# View recent audit logs
docker exec -it iam-postgres psql -U postgres -d iam_system -c "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 10;"
```
