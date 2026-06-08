# Splynx Traffic Guard

Detects and removes anomalous traffic counter entries from Splynx caused by sporadic NetFlow v9 accounting bugs.

## Problem

After upgrading a tower router to NetFlow v9, Splynx occasionally records impossible traffic volumes (multi-TB or even PB in a single day) for customer services. This script detects these anomalies and removes them automatically.

## Scripts

### `traffic_guard.php` — Hourly Cron Job (Delta-Based)

Runs every 15 minutes. Compares today's traffic counters against the previous snapshot to detect impossible growth rates.

**Logic:**
- Fetches today's traffic counters from Splynx (~2 seconds)
- Compares each service against last snapshot's values
- Calculates allowed growth = configured GB/hour × hours since last check
- If delta exceeds allowed growth → bogus → delete + Slack alert
- Negative deltas (counter went backwards) are also flagged
- Saves a snapshot for the next run

**Scales automatically:**
- If the previous check was 15 min ago → allows ~22.5 GB growth
- If previous check was 3 hours ago (missed runs) → allows 270 GB growth
- First run of the day → allows threshold × hours since midnight

```bash
# Normal run
php traffic_guard.php

# Preview without deleting
php traffic_guard.php --dry-run
```

### `cleanup_since_may.php` — One-Time Cleanup

Scans traffic counters for a date range, finds anomalies over the daily threshold (1TB), displays them in a table, and prompts before deleting.

```bash
# Preview (no deletions)
php cleanup_since_may.php --dry-run --start=2026-05-23

# Run for real (prompts before deleting)
php cleanup_since_may.php --start=2026-05-23

# Custom date range
php cleanup_since_may.php --dry-run --start=2026-05-01 --end=2026-06-01
```

## Setup

### 1. Configuration

Copy the example and fill in your details:
```bash
cp config.php.example config.php
```

Edit `config.php`:
- `$apiKey` / `$apiSecret` — Splynx API credentials
- `$slackWebhookUrl` — Slack incoming webhook for alerts
- `$thresholdPerHourGB` — allowed growth per hour (default: 90 GB)
- `$anomalyThresholdBytes` — absolute daily threshold for cleanup script (default: 1 TB)

### 2. File Permissions

```bash
chown -R www-data:www-data /var/www/html/splynx-traffic-guard/
```

### 3. Cron Entry (www-data)

```bash
sudo -u www-data crontab -e
```

Add:
```
# Splynx Traffic Guard — delta-based anomaly detection every 15 minutes
5,20,35,50 * * * * /usr/bin/php /var/www/html/splynx-traffic-guard/traffic_guard.php >> /var/www/html/splynx-traffic-guard/traffic_guard.log 2>&1
```

### 4. Log Rotation

```bash
sudo ln -s /var/www/html/splynx-traffic-guard/logrotate.conf /etc/logrotate.d/splynx-traffic-guard
```

Rotates weekly, keeps 4 weeks compressed.

## How It Works

### Delta Detection (traffic_guard.php)

```
Run N:   snapshot = {svc_207: 50GB, svc_435: 12GB, ...}  @ 13:05
Run N+1: current  = {svc_207: 55GB, svc_435: 12GB, ...}  @ 13:20
         delta    = {svc_207: +5GB,  svc_435: 0GB}
         allowed  = 90GB × 0.25h = 22.5GB
         → All good

Run N+2: current  = {svc_207: 55GB, svc_435: 4000000GB, ...}  @ 13:35
         delta    = {svc_207: 0GB,   svc_435: +3999988GB}
         allowed  = 90GB × 0.25h = 22.5GB
         → svc_435 ANOMALY → DELETE + Slack alert
```

### Slack Alerts

Notifications go to the helpdesk channel with:
- Which service was affected
- The date and delta volume
- Whether it was successfully deleted
- The detection reason (excessive_growth, negative_delta, etc.)

## Files

| File | Purpose |
|------|---------|
| `traffic_guard.php` | Hourly delta-based detection cron job |
| `cleanup_since_may.php` | One-time bulk cleanup with interactive confirmation |
| `config.php` | API credentials, thresholds, Slack webhook |
| `config.php.example` | Template for config |
| `snapshot.json` | Runtime state (previous counter values) |
| `logrotate.conf` | Log rotation config (symlink to /etc/logrotate.d/) |
| `test_api.php` | API connectivity test script |
