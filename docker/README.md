# Docker Deployment Guide

Complete Docker containerization for the Power Plant AI Auditing System with TimescaleDB, continuous monitoring, and interactive dashboard.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Docker Compose Stack                     │
├─────────────────────────────────────────────────────────────┤
│                                                               │
│  ┌──────────────────┐     ┌──────────────────┐             │
│  │   TimescaleDB    │◄────│   audit_app      │             │
│  │   (PostgreSQL)   │     │  (Continuous     │             │
│  │                  │     │   Monitoring)    │             │
│  │  - sensor_data   │     └──────────────────┘             │
│  │  - detection_    │              │                        │
│  │    results       │              │                        │
│  │  - audit_log     │              ▼                        │
│  │                  │     ┌──────────────────┐             │
│  │  Port: 5432      │◄────│   dashboard      │             │
│  └──────────────────┘     │  (Dash/Plotly)   │             │
│                            │                  │             │
│                            │  Port: 8050      │             │
│                            └──────────────────┘             │
│                                     │                        │
│                                     ▼                        │
│                            http://localhost:8050            │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Prerequisites

- Docker Engine 20.10+
- Docker Compose 2.0+
- 4GB+ available RAM
- 10GB+ available disk space

### 2. Initial Setup

```bash
# Navigate to project root
cd /path/to/AI-Auditig-Systems

# Copy environment template
cp docker/.env.example docker/.env

# Generate secure secrets
python3 << 'EOF'
import secrets
print(f"HMAC_SECRET_KEY={secrets.token_hex(32)}")
print(f"POSTGRES_PASSWORD={secrets.token_urlsafe(32)}")
EOF

# Edit docker/.env and paste the generated secrets
nano docker/.env
```

### 3. Build and Launch

```bash
# Build containers
docker-compose -f docker/docker-compose.yml build

# Start services
docker-compose -f docker/docker-compose.yml up -d

# View logs
docker-compose -f docker/docker-compose.yml logs -f
```

### 4. Access Dashboard

Open your browser to: http://localhost:8050

## Services

### TimescaleDB (PostgreSQL)

**Purpose**: Time-series database for sensor data, detection results, and audit logs

**Container**: `audit_timescaledb`
**Port**: 5432 (configurable)
**Health Check**: `pg_isready`

**Features**:
- Hypertables for time-series optimization
- Automatic compression (7-14 day delay)
- Retention policies (90-180 days)
- Continuous aggregates for real-time analytics
- Audit chain verification functions

**Connect Manually**:
```bash
docker exec -it audit_timescaledb psql -U audit_user -d audit_db

# Verify chain integrity
SELECT * FROM verify_audit_chain();

# Get detection statistics
SELECT * FROM get_detection_stats();
```

### Audit Application

**Purpose**: Continuous anomaly detection and auditing

**Container**: `audit_app`
**Command**: `python scripts/run_continuous_auditing.py`

**Features**:
- Generates synthetic sensor data
- Runs SPC, Ensemble, and Physics detectors
- Stores results in TimescaleDB
- Cryptographic audit logging
- Automatic attack scenario injection (configurable)

**View Logs**:
```bash
docker-compose -f docker/docker-compose.yml logs -f audit_app
```

### Dashboard

**Purpose**: Interactive visualization and monitoring

**Container**: `audit_dashboard`
**Port**: 8050 (configurable)
**Framework**: Dash + Plotly

**Features**:
- Real-time detection timeline
- Anomaly score distributions
- Feature importance charts
- Audit log viewer
- Attack scenario analysis

**Access**:
```bash
open http://localhost:8050
# or
curl http://localhost:8050/health
```

## Configuration

### Environment Variables

Edit `docker/.env`:

```bash
# Database
POSTGRES_DB=audit_db
POSTGRES_USER=audit_user
POSTGRES_PASSWORD=<strong-password>
POSTGRES_PORT=5432

# Security
HMAC_SECRET_KEY=<64-char-hex-key>
LOG_LEVEL=INFO

# Detection Parameters
DETECTION_WINDOW_DAYS=7
ANOMALY_CONTAMINATION=0.01
SPC_SIGMA=3.0
PHYSICS_VIOLATION_THRESHOLD=0.3

# Dashboard
DASHBOARD_HOST=0.0.0.0
DASHBOARD_PORT=8050
```

### Volume Mounts

**Persistent Data**:
- `timescale_data` - PostgreSQL database files

**Shared Volumes**:
- `../logs:/app/logs` - Application logs (audit_app writes, dashboard reads)
- `../src:/app/src:ro` - Application source code (read-only)

## Common Operations

### Start Services

```bash
docker-compose -f docker/docker-compose.yml up -d
```

### Stop Services

```bash
docker-compose -f docker/docker-compose.yml down
```

### Stop and Remove All Data

```bash
docker-compose -f docker/docker-compose.yml down -v
```

### Restart Single Service

```bash
docker-compose -f docker/docker-compose.yml restart audit_app
```

### View Logs

```bash
# All services
docker-compose -f docker/docker-compose.yml logs -f

# Specific service
docker-compose -f docker/docker-compose.yml logs -f timescaledb
docker-compose -f docker/docker-compose.yml logs -f audit_app
docker-compose -f docker/docker-compose.yml logs -f dashboard
```

### Execute Commands in Container

```bash
# Access database
docker exec -it audit_timescaledb psql -U audit_user -d audit_db

# Access Python shell in app container
docker exec -it audit_application python

# Run tests
docker exec -it audit_application python -m pytest tests/unit/
```

### Check Service Health

```bash
docker-compose -f docker/docker-compose.yml ps
```

Expected output:
```
NAME                  STATUS              PORTS
audit_timescaledb     Up (healthy)        0.0.0.0:5432->5432/tcp
audit_application     Up
audit_dashboard       Up (healthy)        0.0.0.0:8050->8050/tcp
```

## Database Schema

### Tables

**sensor_data** (hypertable):
- Stores raw sensor telemetry
- 90-day retention policy
- 7-day compression delay

**detection_results** (hypertable):
- Stores anomaly detection results
- 180-day retention policy
- 14-day compression delay

**audit_log** (hypertable):
- Cryptographic audit trail
- No retention policy (permanent)
- 30-day compression delay

### Views

**detection_summary** (materialized):
- Hourly aggregates of detection statistics

**recent_anomalies** (continuous aggregate):
- 5-minute buckets of recent anomalies
- Auto-refreshes every 5 minutes

### Functions

**verify_audit_chain()**:
```sql
SELECT * FROM verify_audit_chain();
```

Returns chain integrity status.

**get_detection_stats(start_time, end_time)**:
```sql
SELECT * FROM get_detection_stats(
    NOW() - INTERVAL '24 hours',
    NOW()
);
```

Returns detection statistics by detector type.

## Monitoring

### Database Metrics

```sql
-- Check hypertable stats
SELECT * FROM timescaledb_information.hypertables;

-- Check compression status
SELECT * FROM timescaledb_information.compression_settings;

-- Check chunk retention
SELECT * FROM timescaledb_information.data_nodes;

-- Recent detections
SELECT * FROM recent_anomalies
ORDER BY bucket DESC
LIMIT 20;
```

### Application Logs

```bash
# Audit app logs
docker-compose -f docker/docker-compose.yml logs -f audit_app

# Look for detection events
docker-compose -f docker/docker-compose.yml logs audit_app | grep "Detection:"

# Look for anomalies
docker-compose -f docker/docker-compose.yml logs audit_app | grep "ANOMALY"
```

### Resource Usage

```bash
# Container stats
docker stats

# Disk usage
docker system df

# Volume size
docker volume ls
docker volume inspect audit_timescale_data
```

## Troubleshooting

### Services Won't Start

**Check logs**:
```bash
docker-compose -f docker/docker-compose.yml logs
```

**Common issues**:
1. Port 5432 already in use → Change `POSTGRES_PORT` in `.env`
2. Port 8050 already in use → Change `DASHBOARD_PORT` in `.env`
3. Out of disk space → Clean up: `docker system prune -a`
4. Missing `.env` file → Copy from `.env.example`

### Database Connection Failed

**Verify TimescaleDB is healthy**:
```bash
docker-compose -f docker/docker-compose.yml ps timescaledb
```

**Check connection**:
```bash
docker exec -it audit_timescaledb pg_isready -U audit_user
```

**Reset database**:
```bash
docker-compose -f docker/docker-compose.yml down -v
docker-compose -f docker/docker-compose.yml up -d
```

### Dashboard Not Loading

**Check dashboard health**:
```bash
curl http://localhost:8050/health
```

**View dashboard logs**:
```bash
docker-compose -f docker/docker-compose.yml logs -f dashboard
```

**Restart dashboard**:
```bash
docker-compose -f docker/docker-compose.yml restart dashboard
```

### Audit Chain Verification Failed

**Check chain integrity**:
```bash
docker exec -it audit_timescaledb psql -U audit_user -d audit_db \
    -c "SELECT * FROM verify_audit_chain();"
```

**If chain is broken**:
1. Check audit logs for tampering
2. Review security logs
3. Restore from backup if critical

### Performance Issues

**Check resource usage**:
```bash
docker stats
```

**Optimize database**:
```sql
-- Vacuum and analyze
VACUUM ANALYZE sensor_data;
VACUUM ANALYZE detection_results;
VACUUM ANALYZE audit_log;

-- Rebuild indexes
REINDEX TABLE sensor_data;
REINDEX TABLE detection_results;
```

**Adjust compression**:
```sql
-- Change compression age
SELECT alter_job(job_id, config => '{"compress_after": "3 days"}')
FROM timescaledb_information.jobs
WHERE proc_name = 'policy_compression';
```

## Security Considerations

### Production Checklist

- [ ] Change all default passwords
- [ ] Generate strong HMAC secret (64+ chars)
- [ ] Use environment-specific `.env` files
- [ ] Enable TLS for PostgreSQL connections
- [ ] Restrict network access (use firewall rules)
- [ ] Enable Docker secrets for sensitive data
- [ ] Set up log aggregation (ELK, Splunk, etc.)
- [ ] Configure backup strategy
- [ ] Enable audit logging at OS level
- [ ] Implement rate limiting on dashboard
- [ ] Use read-only volumes where possible
- [ ] Run containers as non-root user

### Secrets Management

**Development**:
```bash
# Local .env file (not committed)
cp docker/.env.example docker/.env
```

**Production**:
```bash
# Use Docker secrets
echo "my_strong_password" | docker secret create db_password -
echo "my_hmac_key" | docker secret create hmac_key -

# Update docker-compose to use secrets
```

### Network Isolation

**Restrict external access**:
```yaml
# In docker-compose.yml
services:
  timescaledb:
    ports:
      - "127.0.0.1:5432:5432"  # Localhost only
```

**Use internal network**:
```yaml
networks:
  audit_network:
    driver: bridge
    internal: true  # No external connectivity
```

## Backup and Restore

### Database Backup

```bash
# Backup entire database
docker exec audit_timescaledb pg_dump \
    -U audit_user -d audit_db \
    --format=custom \
    --file=/tmp/backup.dump

# Copy backup out of container
docker cp audit_timescaledb:/tmp/backup.dump ./backup.dump
```

### Database Restore

```bash
# Copy backup into container
docker cp ./backup.dump audit_timescaledb:/tmp/backup.dump

# Restore database
docker exec audit_timescaledb pg_restore \
    -U audit_user -d audit_db \
    --clean \
    /tmp/backup.dump
```

### Automated Backups

```bash
# Add to crontab
0 2 * * * /path/to/scripts/backup_database.sh

# backup_database.sh
#!/bin/bash
docker exec audit_timescaledb pg_dump \
    -U audit_user -d audit_db \
    --format=custom \
    --file=/tmp/backup_$(date +\%Y\%m\%d_\%H\%M\%S).dump
```

## Performance Tuning

### PostgreSQL Configuration

Edit TimescaleDB container:

```yaml
environment:
  POSTGRES_SHARED_BUFFERS: "2GB"
  POSTGRES_EFFECTIVE_CACHE_SIZE: "6GB"
  POSTGRES_MAINTENANCE_WORK_MEM: "512MB"
  POSTGRES_CHECKPOINT_COMPLETION_TARGET: "0.9"
  POSTGRES_WAL_BUFFERS: "16MB"
  POSTGRES_DEFAULT_STATISTICS_TARGET: "100"
```

### Docker Resource Limits

```yaml
services:
  timescaledb:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
        reservations:
          memory: 2G
```

## Deployment Options

### Local Development

```bash
docker-compose -f docker/docker-compose.yml up
```

### Cloud Deployment (AWS)

```bash
# Use ECS task definition
# Mount EFS for persistent storage
# Use RDS for PostgreSQL (instead of container)
# Use ALB for dashboard access
```

### Kubernetes

```bash
# Convert to Kubernetes manifests
kompose convert -f docker/docker-compose.yml

# Deploy to cluster
kubectl apply -f deployments/
```

## FAQ

**Q: Can I run this on Windows/Mac?**
A: Yes, Docker Desktop supports all platforms.

**Q: How much disk space is needed?**
A: Minimum 10GB, recommend 50GB+ for production.

**Q: Can I use existing PostgreSQL?**
A: Yes, run `init-db.sql` on your existing instance.

**Q: How do I scale the system?**
A: Use multiple `audit_app` replicas with load balancing.

**Q: Is the audit log tamper-proof?**
A: Yes, cryptographic chain verification detects modifications.

**Q: Can I export data?**
A: Yes, use `pg_dump` or query via SQL.

## Support

For issues or questions:
1. Check logs: `docker-compose logs`
2. Review this README
3. Check project documentation
4. Submit GitHub issue

## License

See main project LICENSE file.
