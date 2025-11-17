# Deployment Guide

## Prerequisites

- Docker and Docker Compose installed
- Domain name configured (for production)
- SSL certificates (Let's Encrypt recommended)
- SMTP service (Gmail, SendGrid, AWS SES, etc.)
- Twilio account (for SMS MFA)
- PostgreSQL database (can use Docker or managed service)
- Redis instance (can use Docker or managed service)

## Quick Start with Docker Compose

### 1. Clone and Configure

```bash
# Clone repository
git clone <repository-url>
cd Complete-Identity-Access-Management-IAM-System-with-RBAC-MFA-Session-Security

# Copy environment file
cp .env.example .env

# Edit .env with your configuration
nano .env
```

### 2. Generate Secrets

```bash
# Generate strong secrets (on Linux/Mac)
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# Add these to your .env file:
# JWT_ACCESS_SECRET=<generated-secret-1>
# JWT_REFRESH_SECRET=<generated-secret-2>
# SESSION_SECRET=<generated-secret-3>
```

### 3. Start Services

```bash
# Start all services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f backend
```

### 4. Verify Installation

```bash
# Health check
curl http://localhost/api/v1/health

# Should return: {"status":"ok","timestamp":"...","service":"Enterprise IAM System"}
```

## Production Deployment

### AWS Deployment

#### 1. Infrastructure Setup

```bash
# Create VPC and subnets
# Set up security groups
# Launch RDS PostgreSQL instance
# Launch ElastiCache Redis cluster
# Set up Application Load Balancer
# Configure Auto Scaling Group
```

#### 2. Build and Push Docker Image

```bash
# Build image
docker build -t iam-system:latest .

# Tag for ECR
docker tag iam-system:latest <account-id>.dkr.ecr.<region>.amazonaws.com/iam-system:latest

# Push to ECR
aws ecr get-login-password --region <region> | docker login --username AWS --password-stdin <account-id>.dkr.ecr.<region>.amazonaws.com
docker push <account-id>.dkr.ecr.<region>.amazonaws.com/iam-system:latest
```

#### 3. ECS Task Definition

```json
{
  "family": "iam-system",
  "containerDefinitions": [
    {
      "name": "backend",
      "image": "<account-id>.dkr.ecr.<region>.amazonaws.com/iam-system:latest",
      "memory": 512,
      "cpu": 256,
      "essential": true,
      "portMappings": [
        {
          "containerPort": 3000,
          "protocol": "tcp"
        }
      ],
      "environment": [
        {"name": "NODE_ENV", "value": "production"},
        {"name": "PORT", "value": "3000"},
        {"name": "DB_HOST", "value": "<rds-endpoint>"},
        {"name": "REDIS_HOST", "value": "<elasticache-endpoint>"}
      ],
      "secrets": [
        {"name": "JWT_ACCESS_SECRET", "valueFrom": "arn:aws:secretsmanager:..."},
        {"name": "JWT_REFRESH_SECRET", "valueFrom": "arn:aws:secretsmanager:..."}
      ],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/iam-system",
          "awslogs-region": "<region>",
          "awslogs-stream-prefix": "ecs"
        }
      }
    }
  ]
}
```

#### 4. Configure Load Balancer

- Target Group: Port 3000, HTTP
- Health Check: /api/v1/health
- Interval: 30 seconds
- Timeout: 5 seconds
- Healthy threshold: 2
- Unhealthy threshold: 3

#### 5. SSL Certificate

```bash
# Request certificate via ACM
aws acm request-certificate \
  --domain-name example.com \
  --validation-method DNS \
  --subject-alternative-names www.example.com

# Configure HTTPS listener on ALB
```

### Azure Deployment

#### 1. Create Resources

```bash
# Create resource group
az group create --name iam-system-rg --location eastus

# Create Container Registry
az acr create --resource-group iam-system-rg --name iamsystemacr --sku Basic

# Create PostgreSQL
az postgres server create \
  --resource-group iam-system-rg \
  --name iam-postgres \
  --admin-user iamadmin \
  --admin-password <password> \
  --sku-name GP_Gen5_2

# Create Redis Cache
az redis create \
  --resource-group iam-system-rg \
  --name iam-redis \
  --location eastus \
  --sku Basic \
  --vm-size c0
```

#### 2. Deploy to Azure App Service

```bash
# Build and push image
docker build -t iam-system:latest .
az acr login --name iamsystemacr
docker tag iam-system:latest iamsystemacr.azurecr.io/iam-system:latest
docker push iamsystemacr.azurecr.io/iam-system:latest

# Create App Service
az appservice plan create \
  --name iam-service-plan \
  --resource-group iam-system-rg \
  --is-linux \
  --sku P1V2

az webapp create \
  --resource-group iam-system-rg \
  --plan iam-service-plan \
  --name iam-system \
  --deployment-container-image-name iamsystemacr.azurecr.io/iam-system:latest

# Configure app settings
az webapp config appsettings set \
  --resource-group iam-system-rg \
  --name iam-system \
  --settings \
    NODE_ENV=production \
    DB_HOST=<postgres-host> \
    REDIS_HOST=<redis-host>
```

### Google Cloud Platform Deployment

#### 1. Setup GCP Resources

```bash
# Create project
gcloud projects create iam-system-project

# Enable APIs
gcloud services enable \
  container.googleapis.com \
  sqladmin.googleapis.com \
  redis.googleapis.com

# Create Cloud SQL (PostgreSQL)
gcloud sql instances create iam-postgres \
  --database-version=POSTGRES_15 \
  --cpu=2 \
  --memory=4GB \
  --region=us-central1

# Create Redis instance
gcloud redis instances create iam-redis \
  --size=1 \
  --region=us-central1
```

#### 2. Deploy to Cloud Run

```bash
# Build and push to Container Registry
docker build -t iam-system:latest .
docker tag iam-system:latest gcr.io/<project-id>/iam-system:latest
docker push gcr.io/<project-id>/iam-system:latest

# Deploy to Cloud Run
gcloud run deploy iam-system \
  --image gcr.io/<project-id>/iam-system:latest \
  --platform managed \
  --region us-central1 \
  --set-env-vars NODE_ENV=production \
  --set-cloudsql-instances <project-id>:us-central1:iam-postgres \
  --allow-unauthenticated
```

## Database Migration

### Initial Setup

```bash
# Run schema
docker exec -i iam-postgres psql -U postgres -d iam_system < database/schema.sql
```

### Backup

```bash
# Backup database
docker exec iam-postgres pg_dump -U postgres iam_system > backup.sql

# Or with timestamp
docker exec iam-postgres pg_dump -U postgres iam_system > backup_$(date +%Y%m%d_%H%M%S).sql
```

### Restore

```bash
# Restore from backup
docker exec -i iam-postgres psql -U postgres -d iam_system < backup.sql
```

## SSL/TLS Configuration

### Let's Encrypt (Certbot)

```bash
# Install certbot
sudo apt-get install certbot python3-certbot-nginx

# Generate certificate
sudo certbot --nginx -d example.com -d www.example.com

# Auto-renewal (add to crontab)
0 0 * * * certbot renew --quiet
```

### Update Nginx Configuration

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;

    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    # ... rest of configuration
}
```

## Monitoring Setup

### Prometheus + Grafana

```yaml
# docker-compose.monitoring.yml
version: '3.8'

services:
  prometheus:
    image: prom/prometheus
    ports:
      - "9090:9090"
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml

  grafana:
    image: grafana/grafana
    ports:
      - "3001:3000"
    environment:
      - GF_SECURITY_ADMIN_PASSWORD=admin
```

### Logging with ELK Stack

```yaml
# docker-compose.logging.yml
version: '3.8'

services:
  elasticsearch:
    image: elasticsearch:8.11.0
    environment:
      - discovery.type=single-node

  logstash:
    image: logstash:8.11.0
    volumes:
      - ./logstash.conf:/usr/share/logstash/pipeline/logstash.conf

  kibana:
    image: kibana:8.11.0
    ports:
      - "5601:5601"
```

## Scaling Considerations

### Horizontal Scaling

```bash
# Scale backend instances
docker-compose up -d --scale backend=3

# Or with Kubernetes
kubectl scale deployment iam-backend --replicas=3
```

### Database Connection Pooling

```typescript
// Increase max connections in config
database: {
  maxConnections: 50,
  idleTimeoutMillis: 30000,
}
```

### Redis Cluster

```yaml
# Use Redis Cluster for high availability
redis:
  image: redis:7-alpine
  command: redis-server --cluster-enabled yes
```

## Troubleshooting

### Backend Won't Start

```bash
# Check logs
docker-compose logs backend

# Common issues:
# 1. Database not ready - wait for health check
# 2. Redis not connected - check REDIS_HOST
# 3. Missing environment variables - verify .env
```

### Database Connection Issues

```bash
# Test connection
docker exec -it iam-postgres psql -U postgres -d iam_system

# Check if schema loaded
\dt

# View tables
SELECT * FROM users LIMIT 1;
```

### Performance Issues

```bash
# Check resource usage
docker stats

# Monitor PostgreSQL
docker exec iam-postgres pg_top

# Monitor Redis
docker exec iam-redis redis-cli INFO stats
```

## Rollback Procedure

```bash
# Tag current deployment
docker tag iam-system:latest iam-system:backup-$(date +%Y%m%d)

# Rollback to previous version
docker-compose down
docker pull iam-system:previous-version
docker-compose up -d

# Restore database if needed
docker exec -i iam-postgres psql -U postgres -d iam_system < backup.sql
```

## Maintenance Tasks

### Daily
- Monitor error logs
- Check failed login attempts
- Review security events

### Weekly
- Review audit logs
- Check disk space
- Monitor API response times

### Monthly
- Update dependencies
- Review user permissions
- Test backup/restore
- Security scan

### Quarterly
- Rotate secrets
- Security audit
- Performance optimization
- Load testing
